//! Outbound email through Bytebury Mailer, which sends from the email account
//! connected on bytebury.com.

use crate::domain::one_time_passcode;
use crate::domain::value_objects::email::Email;
use crate::domain::value_objects::one_time_code::OneTimeCode;
use crate::infra::bytebury;
use crate::infra::markdown::escape_html;
use crate::infra::origin;
use crate::infra::seo;
use crate::prelude::*;
use bibby::email;
use bibby::mailer::SendEmailRequest;
use chrono::NaiveDate;

/// Emails a sign-in code. The caller needs to know whether this landed: an
/// undelivered code should not count against the resend cooldown.
///
/// The first code an email sign-up receives doubles as proof they own the
/// address, so `verifying` swaps the copy to say so.
pub async fn send_sign_in_code(
    recipient: &Email,
    first_name: &str,
    code: &OneTimeCode,
    verifying: bool,
) -> Result<()> {
    let app_name = seo::app_name_from_env();
    send(&sign_in_code_request(
        recipient, first_name, code, verifying, &app_name,
    ))
    .await
}

fn sign_in_code_request(
    recipient: &Email,
    first_name: &str,
    code: &OneTimeCode,
    verifying: bool,
    app_name: &str,
) -> SendEmailRequest {
    let (subject, heading, purpose, ignore) = if verifying {
        (
            format!("Verify your {app_name} email"),
            "Verify your email",
            "use this code to verify your email and finish creating your account on",
            "If you didn't sign up, you can ignore this email. The account won't be \
             usable without this code.",
        )
    } else {
        (
            format!("Your {app_name} sign-in code"),
            "Your sign-in code",
            "use this code to sign in to",
            "If you didn't try to sign in, you can ignore this email. Nobody can \
             get into your account without this code.",
        )
    };
    let body = format!(
        "<h1>{}</h1>\
         <p>Hi {}, {} {}:</p>\
         <p style=\"margin: 32px 0; text-align: center; font-size: 36px; font-weight: bold; letter-spacing: 8px; font-family: monospace;\">\
             {}\
         </p>\
         <p>This code expires in {} minutes and can only be used once.</p>\
         <p>{}</p>",
        heading,
        escape_html(first_name),
        purpose,
        escape_html(app_name),
        code.as_str(),
        one_time_passcode::TTL_MINUTES,
        ignore,
    );

    email(subject, body, recipient.as_str())
}

/// Warns someone that their admin-granted Professional access is about to
/// lapse. Sent from the daily scheduler tick a month, a week, and a day out.
/// Delivery failures are logged — a bounced reminder must not stop the tick
/// from recording that the reminder was attempted, or every later tick would
/// retry it forever.
pub async fn send_plan_expiry_reminder(
    user_id: PrimaryKey,
    recipient: &str,
    first_name: &str,
    days_remaining: i64,
    expires_on: NaiveDate,
) {
    let app_name = seo::app_name_from_env();
    let app_origin = origin::resolve(None);
    let request = plan_expiry_reminder_request(
        recipient,
        first_name,
        days_remaining,
        expires_on,
        &app_name,
        &app_origin,
    );
    if let Err(error) = send(&request).await {
        error!(%error, user_id, "could not send plan expiry reminder");
    }
}

fn plan_expiry_reminder_request(
    recipient: &str,
    first_name: &str,
    days_remaining: i64,
    expires_on: NaiveDate,
    app_name: &str,
    app_origin: &str,
) -> SendEmailRequest {
    let window = match days_remaining {
        d if d <= 0 => "today".to_string(),
        1 => "tomorrow".to_string(),
        d => format!("in {d} days"),
    };
    let subject = format!("Your {app_name} plan ends {window}");
    let body = format!(
        "<h1>Your {} plan ends {}</h1>\
         <p>Hi {}, your Professional access ends on <strong>{}</strong>.</p>\
         <p>When it does, your account moves back to the Free plan. Nothing is \
            deleted — you just lose access to Professional features until you \
            upgrade again.</p>\
         <p style=\"margin: 32px 0; text-align: center;\">\
             <a href=\"{}/upgrade\" style=\"display: inline-block; font-size: 24px; font-weight: bold;\">\
                 Keep My Access\
             </a>\
         </p>\
         <p>If you already arranged an extension with us, you can ignore this email.</p>",
        escape_html(app_name),
        escape_html(&window),
        escape_html(first_name),
        expires_on.format("%B %-d, %Y"),
        escape_html(app_origin),
    );

    email(subject, body, recipient)
}

/// Confirms that an admin-granted plan has lapsed and the account is back on
/// the Free plan. Sent by the same tick that performs the downgrade.
pub async fn send_plan_expired_notice(user_id: PrimaryKey, recipient: &str, first_name: &str) {
    let app_name = seo::app_name_from_env();
    let app_origin = origin::resolve(None);
    let request = plan_expired_notice_request(recipient, first_name, &app_name, &app_origin);
    if let Err(error) = send(&request).await {
        error!(%error, user_id, "could not send plan expired notice");
    }
}

fn plan_expired_notice_request(
    recipient: &str,
    first_name: &str,
    app_name: &str,
    app_origin: &str,
) -> SendEmailRequest {
    let subject = format!("Your {app_name} plan has ended");
    let body = format!(
        "<h1>Your {} plan has ended</h1>\
         <p>Hi {}, your Professional access has ended and your account is back \
            on the Free plan.</p>\
         <p>Nothing was deleted. Upgrading again restores full access to \
            everything exactly as you left it.</p>\
         <p style=\"margin: 32px 0; text-align: center;\">\
             <a href=\"{}/upgrade\" style=\"display: inline-block; font-size: 24px; font-weight: bold;\">\
                 Upgrade Again\
             </a>\
         </p>",
        escape_html(app_name),
        escape_html(first_name),
        escape_html(app_origin),
    );

    email(subject, body, recipient)
}

fn email(subject: String, html: String, recipient: &str) -> SendEmailRequest {
    email! {
        to: recipient,
        subject: subject,
        html: html,
    }
}

fn is_reserved_test_recipient(recipient: &str) -> bool {
    let Some(domain) = recipient
        .trim()
        .rsplit_once('@')
        .map(|(_, d)| d.trim_end_matches('.').to_ascii_lowercase())
    else {
        return false;
    };
    matches!(
        domain.as_str(),
        "example.com" | "example.org" | "example.net" | "localhost"
    ) || domain.ends_with(".example.com")
        || domain.ends_with(".example.org")
        || domain.ends_with(".example.net")
        || domain.ends_with(".example")
        || domain.ends_with(".test")
        || domain.ends_with(".invalid")
        || domain.ends_with(".localhost")
}

async fn send(request: &SendEmailRequest) -> Result<()> {
    if cfg!(test) || crate::infra::api::auth_test::is_enabled() {
        return Ok(());
    }
    if !request.to.is_empty()
        && request
            .to
            .iter()
            .all(|addr| is_reserved_test_recipient(addr))
    {
        info!("skipping outbound email to reserved test domain");
        return Ok(());
    }
    let client = bytebury::from_env()
        .ok_or_else(|| AppError::Internal("BYTEBURY_API_TOKEN must be set to send email".into()))?;
    client
        .mailer()
        .send(request)
        .await
        .map(|_| ())
        .map_err(|error| AppError::Internal(format!("Email delivery failed: {error}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_text_for_html_email_content_and_attributes() {
        assert_eq!(
            escape_html(r#"<Acme & "Co">'s"#),
            "&lt;Acme &amp; &quot;Co&quot;&gt;&#39;s"
        );
    }

    #[test]
    fn builds_sign_in_code_email() {
        let recipient = Email::parse("someone@example.com").unwrap();
        let code = OneTimeCode::parse("042137").unwrap();
        let request = sign_in_code_request(&recipient, "Sam & Co.", &code, false, "Bibby");

        let html = request.html.as_deref().unwrap_or_default();
        assert_eq!(request.subject, "Your Bibby sign-in code");
        assert_eq!(request.to, ["someone@example.com"]);
        assert!(html.contains("Hi Sam &amp; Co."));
        assert!(html.contains("use this code to sign in to Bibby"));
        assert!(html.contains("042137"));
        assert!(html.contains("expires in 10 minutes"));
    }

    #[test]
    fn phrases_each_reminder_window_in_the_subject() {
        let expires_on = NaiveDate::from_ymd_opt(2026, 9, 30).unwrap();
        let subject_for = |days| {
            plan_expiry_reminder_request(
                "someone@example.com",
                "Sam",
                days,
                expires_on,
                "Bibby",
                "https://bibby.example",
            )
            .subject
        };

        assert_eq!(subject_for(30), "Your Bibby plan ends in 30 days");
        assert_eq!(subject_for(7), "Your Bibby plan ends in 7 days");
        assert_eq!(subject_for(1), "Your Bibby plan ends tomorrow");
        assert_eq!(subject_for(0), "Your Bibby plan ends today");
    }

    #[test]
    fn builds_plan_expiry_emails() {
        let reminder = plan_expiry_reminder_request(
            "someone@example.com",
            "Sam & Co.",
            7,
            NaiveDate::from_ymd_opt(2026, 9, 30).unwrap(),
            "Bibby",
            "https://bibby.example",
        );
        let reminder_html = reminder.html.as_deref().unwrap_or_default();
        assert_eq!(reminder.to, ["someone@example.com"]);
        assert!(reminder_html.contains("Hi Sam &amp; Co."));
        assert!(reminder_html.contains("September 30, 2026"));
        assert!(reminder_html.contains("href=\"https://bibby.example/upgrade\""));

        let notice = plan_expired_notice_request(
            "someone@example.com",
            "Sam",
            "Bibby",
            "https://bibby.example",
        );
        let notice_html = notice.html.as_deref().unwrap_or_default();
        assert_eq!(notice.subject, "Your Bibby plan has ended");
        assert!(notice_html.contains("back on the Free plan"));
    }

    #[test]
    fn builds_verification_code_email() {
        let recipient = Email::parse("someone@example.com").unwrap();
        let code = OneTimeCode::parse("042137").unwrap();
        let request = sign_in_code_request(&recipient, "Sam", &code, true, "Bibby");

        assert_eq!(request.subject, "Verify your Bibby email");
        let html = request.html.as_deref().unwrap_or_default();
        assert!(html.contains("verify your email"));
        assert!(html.contains("042137"));
    }

    #[test]
    fn skips_reserved_test_domains_but_allows_real_addresses() {
        for addr in [
            "lapsed@example.com",
            "TODAY@EXAMPLE.ORG",
            "user@sub.example.net",
            "e2e@foo.example",
            "bot@local.test",
            "nope@box.invalid",
            "dev@localhost",
        ] {
            assert!(is_reserved_test_recipient(addr), "should skip {addr}");
        }
        for addr in ["user@homebody.cloud", "alice@myexample.com", "bob@test.io"] {
            assert!(!is_reserved_test_recipient(addr), "should allow {addr}");
        }
    }

    #[tokio::test]
    async fn send_is_a_noop_during_tests() {
        let req = email(
            "Test".to_string(),
            "<p>Test</p>".to_string(),
            "user@homebody.cloud",
        );
        send(&req).await.expect("test email send should no-op");
    }
}
