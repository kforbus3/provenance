-- Whether a host is waiting for a reboot to finish applying what it installed.
--
-- A kernel or C-library update is installed by the package manager but takes
-- effect only at the next boot. Until then the host is running the old code, and
-- nothing in Provenance could tell: the pending-update count drops to zero the
-- moment apt finishes, so a patched-but-not-rebooted host looked exactly like a
-- patched one, while every vulnerability its update fixed was still live in
-- memory.
--
-- Collected on its own cadence (reboot_checked_at), not inside the hourly
-- inventory refresh: that gate's timestamp is already set on every host when
-- this ships, so a collector folded into it would not run until the next hour.
ALTER TABLE host_inventory
    ADD COLUMN IF NOT EXISTS reboot_required       BOOLEAN,      -- NULL = not checked yet
    ADD COLUMN IF NOT EXISTS reboot_reason         TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS reboot_required_since TIMESTAMPTZ,  -- when the pending change was installed
    ADD COLUMN IF NOT EXISTS newest_kernel         TEXT NOT NULL DEFAULT '', -- newest kernel installed in /boot
    ADD COLUMN IF NOT EXISTS reboot_checked_at     TIMESTAMPTZ;
