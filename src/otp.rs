/// Extracts likely 4–8 digit verification / OTP codes from incoming notifications or SMS.
pub fn extract_otp(title: &str, body: &str) -> Option<String> {
    let combined = format!("{title} {body}");
    let lower = combined.to_lowercase();

    let keywords = [
        "otp",
        "code",
        "verification",
        "verify",
        "pin",
        "passcode",
        "2fa",
        "one-time",
        "security code",
        "login",
        "auth",
        "confirm",
    ];
    if !keywords.iter().any(|kw| lower.contains(kw)) {
        return None;
    }

    // Scan whitespace/punctuation-delimited tokens for a clean 4-8 digit numeric (or G-123456) token.
    for raw in combined.split(|c: char| c.is_whitespace() || matches!(c, ':' | '.' | ',' | '(' | ')' | '[' | ']' | '<' | '>')) {
        let token = raw.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '-');
        let digits = token
            .strip_prefix("G-")
            .or_else(|| token.strip_prefix("g-"))
            .unwrap_or(token);
        if (4..=8).contains(&digits.len()) && digits.bytes().all(|b| b.is_ascii_digit()) {
            // Avoid matching obvious 4-digit calendar years when no stronger cue exists.
            if digits.len() == 4 && (digits.starts_with("19") || digits.starts_with("20")) {
                continue;
            }
            return Some(digits.to_string());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_common_otp_formats() {
        assert_eq!(
            extract_otp("Messages", "Your verification code is 482910. Do not share it."),
            Some("482910".into())
        );
        assert_eq!(
            extract_otp("Google", "G-901244 is your Google verification code."),
            Some("901244".into())
        );
        assert_eq!(
            extract_otp("Bank", "Use OTP: 7391 to confirm login."),
            Some("7391".into())
        );
    }

    #[test]
    fn ignores_non_otp_numbers_and_years() {
        assert_eq!(
            extract_otp("Alice", "Meet me at 1830 near gate 42"),
            None
        );
        assert_eq!(
            extract_otp("Security update", "Check your 2026 verification summary"),
            None
        );
    }
}
