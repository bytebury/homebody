-- Remove retired Google Analytics and Profile Photo Uploads feature toggles.
-- Homebody never ships Google Analytics, and profile photo uploads are always enabled.

DELETE FROM feature_toggles
 WHERE key IN ('google_analytics', 'profile_photo_uploads');
