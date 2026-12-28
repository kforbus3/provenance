-- Addresses a range scan must never touch, such as a honeypot (every probe is an
-- alert) or a device that misbehaves when scanned. IP addresses or CIDRs inside the
-- range, validated by the API.
ALTER TABLE net_scan_ranges ADD COLUMN IF NOT EXISTS exclude TEXT[] NOT NULL DEFAULT '{}';
