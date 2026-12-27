-- Reviewer sign-in: the addresses in its value sign in with no emailed code.
-- Off, with no addresses, until an admin sets it up.
INSERT INTO feature_toggles (key) VALUES ('reviewer_sign_in');
