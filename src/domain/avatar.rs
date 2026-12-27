//! Profile pictures for people who sign up with an email address. Google
//! hands us a photo; an email sign-up gets one of these farm animals instead,
//! or (with the "Profile photo uploads" toggle) a photo of their own, stored
//! in Bytebury and served from `/avatars/{id}`.

/// The animals, each drawn in every one of `COLORS`.
pub const ANIMALS: [&str; 4] = ["cow", "pig", "sheep", "chicken"];
/// Colorways, matching the file names under `public/images/avatars/`.
pub const COLORS: [&str; 4] = ["berry", "mint", "sky", "sunny"];

/// Public URL of one avatar, as served from `public/` under `/assets`.
pub fn url(animal: &str, color: &str) -> String {
    format!("/assets/images/avatars/{animal}-{color}.svg")
}

/// Where an uploaded photo is served from: `users.image_url` holds this.
pub fn uploaded_url(image_id: &str) -> String {
    format!("/avatars/{image_id}")
}

/// The image id behind an uploaded photo's `image_url`, or `None` for a farm
/// animal or a Google photo.
pub fn uploaded_id(image_url: &str) -> Option<&str> {
    image_url
        .strip_prefix("/avatars/")
        .filter(|id| crate::infra::images::is_image_id(id))
}

/// A randomly chosen avatar for a new email sign-up.
pub fn random() -> String {
    use rand::RngExt;
    let mut rng = rand::rng();
    let animal = ANIMALS[rng.random_range(0..ANIMALS.len())];
    let color = COLORS[rng.random_range(0..COLORS.len())];
    url(animal, color)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_uploaded_photos_have_an_id() {
        let id = "4821";
        assert_eq!(uploaded_id(&uploaded_url(id)), Some(id));
        assert_eq!(uploaded_id(&url("cow", "mint")), None);
        assert_eq!(
            uploaded_id("https://lh3.googleusercontent.com/a/photo"),
            None
        );
        assert_eq!(uploaded_id("/avatars/../secret"), None);
    }
    use std::path::Path;

    fn all() -> Vec<String> {
        ANIMALS
            .iter()
            .flat_map(|animal| COLORS.iter().map(move |color| url(animal, color)))
            .collect()
    }

    #[test]
    fn every_avatar_has_a_file_behind_it() {
        for avatar in all() {
            let path = avatar.replacen("/assets/", "public/", 1);
            assert!(
                Path::new(env!("CARGO_MANIFEST_DIR")).join(&path).is_file(),
                "{path} is missing"
            );
        }
    }

    #[test]
    fn random_picks_one_of_the_avatars() {
        let avatars = all();
        for _ in 0..50 {
            assert!(avatars.contains(&random()));
        }
    }
}
