CREATE TABLE `plugins` (
	`id` text PRIMARY KEY,
	`plugin_id` text,
	`name` text,
	`version` text,
	`state` text NOT NULL,
	`manifest` text,
	`manifest_hash` text,
	`requested_permissions` text NOT NULL,
	`approved_permissions` text,
	`errors` text NOT NULL,
	`path` text NOT NULL,
	`missing` integer DEFAULT 0 NOT NULL,
	`note` text,
	`discovered_at` integer NOT NULL,
	`updated_at` integer NOT NULL
);
