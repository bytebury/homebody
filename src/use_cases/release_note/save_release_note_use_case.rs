use crate::domain::release_note::{
    self, Cover, ReleaseNote, ReleaseNoteForm, ReleaseNoteSubmission,
};
use crate::domain::release_note_image::ReleaseNoteImage;
use crate::domain::user::User;
use crate::infra::db::SharedDatabase;
use crate::infra::images::Images;
use crate::infra::webhooks;
use crate::prelude::*;

pub struct SaveReleaseNoteUseCase {
    db: SharedDatabase,
    images: Images,
}

impl SaveReleaseNoteUseCase {
    pub fn new(db: SharedDatabase, images: Images) -> Self {
        Self { db, images }
    }

    /// Creates a post (`existing` is `None`) or updates one, uploading a new
    /// cover first, and claims the body images its content links to.
    ///
    /// Bytebury ends up holding only images a post uses: an image this save
    /// stops using (a replaced cover, a body image taken out of the text) is
    /// deleted once the row no longer points at it, and a new cover is
    /// deleted again if the post can't be saved.
    pub async fn execute(
        &self,
        author: &User,
        existing: Option<&ReleaseNote>,
        submission: ReleaseNoteSubmission,
    ) -> Result<ReleaseNote> {
        let ReleaseNoteSubmission { form, image } = submission;
        let uploaded_id = match image {
            Some(bytes) => Some(self.images.upload(bytes, author.id).await?),
            None => None,
        };

        let saved = self
            .save(author, existing, &form, uploaded_id.as_deref())
            .await;
        let unused = match &saved {
            Ok((_, released)) => released.clone(),
            Err(_) => uploaded_id.into_iter().collect(),
        };
        for id in &unused {
            self.images.delete_or_log(id).await;
        }
        if let Ok((blog, _)) = &saved {
            crate::infra::api::releases::invalidate_releases_feed_cache();
            if existing.is_none() {
                webhooks::release_note_published(blog);
            }
        }
        saved.map(|(blog, _)| blog)
    }

    /// Saves the row and settles which cover and body images it owns, together.
    /// Locks an existing row `FOR UPDATE` before resolving its cover so
    /// concurrent saves each release the exact cover they replaced rather than
    /// a stale pre-request snapshot.
    async fn save(
        &self,
        author: &User,
        existing: Option<&ReleaseNote>,
        form: &ReleaseNoteForm,
        uploaded_id: Option<&str>,
    ) -> Result<(ReleaseNote, Vec<String>)> {
        let mut tx = self.db.begin().await?;
        let (blog, replaced_cover) = match existing {
            Some(blog) => {
                let current_image_id: Option<String> = sqlx::query_scalar(
                    "SELECT image_id FROM release_notes WHERE id = $1 FOR UPDATE",
                )
                .bind(blog.id)
                .fetch_one(&mut *tx)
                .await?;
                let cover = Cover::resolve(
                    current_image_id.as_deref(),
                    uploaded_id.map(str::to_string),
                    form,
                );
                let updated = ReleaseNote::update(&mut *tx, blog.id, form, &cover).await?;
                let replaced =
                    current_image_id.filter(|old| cover.id.as_deref() != Some(old.as_str()));
                (updated, replaced)
            }
            None => {
                let cover = Cover::resolve(None, uploaded_id.map(str::to_string), form);
                let created = ReleaseNote::create(&mut *tx, author.id, form, &cover).await?;
                (created, None)
            }
        };
        let linked = release_note::referenced_image_ids(blog.content.raw());
        ReleaseNoteImage::claim(&mut *tx, blog.id, &linked).await?;
        let mut released = ReleaseNoteImage::release_unused(&mut *tx, blog.id, &linked).await?;
        if let Some(old) = replaced_cover {
            released.push(old);
        }
        tx.commit().await?;
        Ok((blog, released))
    }
}

#[cfg(test)]
mod db_tests {
    use super::*;
    use crate::domain::release_note_image::ReleaseNoteImage;
    use crate::domain::user::Role;
    use crate::test_support::{FakeBytebury, insert_user};
    use crate::use_cases::release_note::ReleaseNoteUseCases;
    use sqlx::PgPool;
    use std::sync::Arc;

    /// Bytes no other test uploads, so `FakeBytebury` can tell this test's
    /// requests apart.
    fn image(test: &str) -> Vec<u8> {
        format!("image for {test}").into_bytes()
    }

    fn submission(
        image_url: &str,
        remove_image: bool,
        image: Option<Vec<u8>>,
    ) -> ReleaseNoteSubmission {
        ReleaseNoteSubmission {
            form: ReleaseNoteForm {
                title: "Hello".into(),
                content: "Body".to_string().into(),
                image_url: image_url.into(),
                remove_image,
                contributors_json: String::new(),
                commit_sha: String::new(),
            },
            image,
        }
    }

    fn blogs(db: &PgPool) -> (ReleaseNoteUseCases, &'static FakeBytebury) {
        let bytebury = FakeBytebury::get();
        (
            ReleaseNoteUseCases::new(Arc::new(db.clone()), bytebury.images(db)),
            bytebury,
        )
    }

    fn id_of(path: &str) -> String {
        release_note::referenced_image_ids(path).remove(0)
    }

    #[sqlx::test]
    async fn bytebury_holds_only_the_cover_a_post_uses(db: PgPool) {
        let (blogs, bytebury) = blogs(&db);
        let bytes = image("only_the_cover");
        let admin = insert_user(&db, "admin@example.com", Role::Admin, "10.0.0.1").await;

        let first = blogs
            .save
            .execute(&admin, None, submission("", false, Some(bytes.clone())))
            .await
            .unwrap();
        let first_id = first.image_id.clone().unwrap();
        assert_eq!(
            first.cover_url(),
            Some(format!("/releases/images/{first_id}"))
        );

        // Saving without a new file keeps the upload; nothing is touched.
        let kept = blogs
            .save
            .execute(&admin, Some(&first), submission("", false, None))
            .await
            .unwrap();
        assert_eq!(kept.image_id, first.image_id);

        // A new file replaces the old one, which is deleted.
        let replaced = blogs
            .save
            .execute(
                &admin,
                Some(&kept),
                submission("", false, Some(bytes.clone())),
            )
            .await
            .unwrap();
        let replaced_id = replaced.image_id.clone().unwrap();
        assert_ne!(replaced_id, first_id);

        // Deleting the post deletes its image.
        blogs.delete.execute(&replaced).await.unwrap();
        assert!(ReleaseNote::find_by_id(&db, replaced.id).await.is_err());

        let request = |method: &str, id: &String| (method.to_string(), id.clone());
        assert_eq!(
            bytebury.requests_for(&bytes),
            vec![
                request("POST", &first_id),
                request("POST", &replaced_id),
                request("DELETE", &first_id),
                request("DELETE", &replaced_id),
            ]
        );
    }

    #[sqlx::test]
    async fn removing_or_linking_a_cover_deletes_the_upload(db: PgPool) {
        let (blogs, bytebury) = blogs(&db);
        let bytes = image("removing_or_linking");
        let admin = insert_user(&db, "admin@example.com", Role::Admin, "10.0.0.1").await;

        let uploaded = blogs
            .save
            .execute(&admin, None, submission("", false, Some(bytes.clone())))
            .await
            .unwrap();
        let removed = blogs
            .save
            .execute(&admin, Some(&uploaded), submission("", true, None))
            .await
            .unwrap();
        assert_eq!(
            (removed.image_id.as_deref(), removed.image_url.as_str()),
            (None, "")
        );

        let again = blogs
            .save
            .execute(
                &admin,
                Some(&removed),
                submission("", false, Some(bytes.clone())),
            )
            .await
            .unwrap();
        let linked = blogs
            .save
            .execute(
                &admin,
                Some(&again),
                submission("https://example.com/a.png", false, None),
            )
            .await
            .unwrap();
        assert_eq!(linked.image_id, None);
        assert_eq!(
            linked.cover_url().as_deref(),
            Some("https://example.com/a.png")
        );

        assert_eq!(
            bytebury.deleted(&bytes),
            vec![uploaded.image_id.unwrap(), again.image_id.unwrap()]
        );
    }

    #[sqlx::test]
    async fn an_upload_is_deleted_again_when_the_post_cannot_be_saved(db: PgPool) {
        let (blogs, bytebury) = blogs(&db);
        let bytes = image("cannot_be_saved");
        let admin = insert_user(&db, "admin@example.com", Role::Admin, "10.0.0.1").await;
        let gone = ReleaseNote {
            id: 9999,
            ..ReleaseNote::default()
        };

        assert!(
            blogs
                .save
                .execute(
                    &admin,
                    Some(&gone),
                    submission("", false, Some(bytes.clone()))
                )
                .await
                .is_err()
        );
        let requests = bytebury.requests_for(&bytes);
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[0].0, "POST");
        assert_eq!(requests[1], ("DELETE".to_string(), requests[0].1.clone()));
    }

    fn with_content(content: &str) -> ReleaseNoteSubmission {
        let mut submission = submission("", false, None);
        submission.form.content = content.to_string().into();
        submission
    }

    #[sqlx::test]
    async fn body_images_live_and_die_with_the_text_that_links_them(db: PgPool) {
        let (blogs, bytebury) = blogs(&db);
        let bytes = image("body_images_live_and_die");
        let admin = insert_user(&db, "admin@example.com", Role::Admin, "10.0.0.1").await;

        let one = blogs
            .upload_image
            .execute(bytes.clone(), &admin)
            .await
            .unwrap();
        let two = blogs
            .upload_image
            .execute(bytes.clone(), &admin)
            .await
            .unwrap();
        let post = blogs
            .save
            .execute(
                &admin,
                None,
                with_content(&format!("![a]({one})\n\n![b]({two})")),
            )
            .await
            .unwrap();
        assert_eq!(
            ReleaseNoteImage::ids_for_release_note(&db, post.id)
                .await
                .unwrap(),
            vec![id_of(&one), id_of(&two)]
        );

        // Taking an image out of the text deletes it on save.
        let post = blogs
            .save
            .execute(&admin, Some(&post), with_content(&format!("![b]({two})")))
            .await
            .unwrap();
        assert_eq!(
            ReleaseNoteImage::ids_for_release_note(&db, post.id)
                .await
                .unwrap(),
            vec![id_of(&two)]
        );

        // Deleting the post deletes the rest.
        blogs.delete.execute(&post).await.unwrap();
        assert_eq!(bytebury.deleted(&bytes), vec![id_of(&one), id_of(&two)]);
    }

    #[sqlx::test]
    async fn a_post_cannot_take_over_another_posts_image(db: PgPool) {
        let (blogs, bytebury) = blogs(&db);
        let bytes = image("take_over");
        let admin = insert_user(&db, "admin@example.com", Role::Admin, "10.0.0.1").await;

        let shared = blogs
            .upload_image
            .execute(bytes.clone(), &admin)
            .await
            .unwrap();
        let first = blogs
            .save
            .execute(&admin, None, with_content(&format!("![a]({shared})")))
            .await
            .unwrap();
        let second = blogs
            .save
            .execute(&admin, None, with_content(&format!("![a]({shared})")))
            .await
            .unwrap();
        assert!(
            ReleaseNoteImage::ids_for_release_note(&db, second.id)
                .await
                .unwrap()
                .is_empty()
        );

        // So deleting the copy leaves the original's image alone.
        blogs.delete.execute(&second).await.unwrap();
        assert!(bytebury.deleted(&bytes).is_empty());
        assert_eq!(
            ReleaseNoteImage::ids_for_release_note(&db, first.id)
                .await
                .unwrap(),
            vec![id_of(&shared)]
        );
    }

    #[sqlx::test]
    async fn deleting_an_author_finds_all_their_images(db: PgPool) {
        let (blogs, _) = blogs(&db);
        let bytes = image("deleting_an_author");
        let admin = insert_user(&db, "admin@example.com", Role::Admin, "10.0.0.1").await;

        let body = blogs
            .upload_image
            .execute(bytes.clone(), &admin)
            .await
            .unwrap();
        let mut submission = with_content(&format!("![a]({body})"));
        submission.image = Some(bytes);
        let post = blogs.save.execute(&admin, None, submission).await.unwrap();

        let mut ids = ReleaseNote::image_ids_by_user(&db, admin.id).await.unwrap();
        ids.sort();
        let mut expected = vec![post.image_id.unwrap(), id_of(&body)];
        expected.sort();
        assert_eq!(ids, expected);
    }
}
