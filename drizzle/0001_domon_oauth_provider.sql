CREATE TABLE `app_oauth_clients` (
	`id` text PRIMARY KEY NOT NULL,
	`client_id` text NOT NULL,
	`client_secret` text,
	`disabled` integer DEFAULT false,
	`skip_consent` integer,
	`enable_end_session` integer,
	`subject_type` text,
	`scopes` text,
	`user_id` text,
	`created_at` integer,
	`updated_at` integer,
	`name` text,
	`uri` text,
	`icon` text,
	`contacts` text,
	`tos` text,
	`policy` text,
	`software_id` text,
	`software_version` text,
	`software_statement` text,
	`redirect_uris` text NOT NULL,
	`post_logout_redirect_uris` text,
	`token_endpoint_auth_method` text,
	`grant_types` text,
	`response_types` text,
	`public` integer,
	`type` text,
	`require_pkce` integer,
	`reference_id` text,
	`metadata` text,
	`client_discovery_id` text,
	`client_credentials_scopes` text,
	`backchannel_logout_uri` text,
	`backchannel_logout_session_required` integer,
	`application_type` text,
	`jwks` text,
	`jwks_uri` text,
	`dpop_bound_access_tokens` integer DEFAULT false,
	FOREIGN KEY (`user_id`) REFERENCES `users`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE UNIQUE INDEX `app_oauth_clients_client_id_unique` ON `app_oauth_clients` (`client_id`);
--> statement-breakpoint
CREATE INDEX `app_oauth_clients_owner` ON `app_oauth_clients` (`user_id`);
--> statement-breakpoint
CREATE TABLE `app_oauth_refresh_tokens` (
	`id` text PRIMARY KEY NOT NULL,
	`token` text NOT NULL,
	`client_id` text NOT NULL,
	`session_id` text,
	`user_id` text NOT NULL,
	`reference_id` text,
	`expires_at` integer NOT NULL,
	`created_at` integer NOT NULL,
	`revoked` integer,
	`auth_time` integer,
	`authorization_code_id` text,
	`resources` text,
	`requested_user_info_claims` text,
	`rotated_at` integer,
	`rotation_replay_response` text,
	`rotation_replay_expires_at` integer,
	`confirmation` text,
	`scopes` text NOT NULL,
	FOREIGN KEY (`client_id`) REFERENCES `app_oauth_clients`(`client_id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`session_id`) REFERENCES `sessions`(`id`) ON UPDATE no action ON DELETE set null,
	FOREIGN KEY (`user_id`) REFERENCES `users`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE UNIQUE INDEX `app_oauth_refresh_tokens_token_unique` ON `app_oauth_refresh_tokens` (`token`);
--> statement-breakpoint
CREATE INDEX `app_oauth_refresh_client` ON `app_oauth_refresh_tokens` (`client_id`);
--> statement-breakpoint
CREATE INDEX `app_oauth_refresh_session` ON `app_oauth_refresh_tokens` (`session_id`);
--> statement-breakpoint
CREATE INDEX `app_oauth_refresh_user` ON `app_oauth_refresh_tokens` (`user_id`);
--> statement-breakpoint
CREATE INDEX `app_oauth_refresh_expiry` ON `app_oauth_refresh_tokens` (`expires_at`);
--> statement-breakpoint
CREATE INDEX `app_oauth_refresh_revoked` ON `app_oauth_refresh_tokens` (`revoked`);
--> statement-breakpoint
CREATE TABLE `app_oauth_access_tokens` (
	`id` text PRIMARY KEY NOT NULL,
	`token` text,
	`client_id` text NOT NULL,
	`session_id` text,
	`user_id` text,
	`reference_id` text,
	`refresh_id` text,
	`expires_at` integer NOT NULL,
	`created_at` integer NOT NULL,
	`authorization_code_id` text,
	`resources` text,
	`requested_user_info_claims` text,
	`revoked` integer,
	`confirmation` text,
	`scopes` text NOT NULL,
	FOREIGN KEY (`client_id`) REFERENCES `app_oauth_clients`(`client_id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`session_id`) REFERENCES `sessions`(`id`) ON UPDATE no action ON DELETE set null,
	FOREIGN KEY (`user_id`) REFERENCES `users`(`id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`refresh_id`) REFERENCES `app_oauth_refresh_tokens`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE UNIQUE INDEX `app_oauth_access_tokens_token_unique` ON `app_oauth_access_tokens` (`token`);
--> statement-breakpoint
CREATE INDEX `app_oauth_access_client` ON `app_oauth_access_tokens` (`client_id`);
--> statement-breakpoint
CREATE INDEX `app_oauth_access_session` ON `app_oauth_access_tokens` (`session_id`);
--> statement-breakpoint
CREATE INDEX `app_oauth_access_user` ON `app_oauth_access_tokens` (`user_id`);
--> statement-breakpoint
CREATE INDEX `app_oauth_access_refresh` ON `app_oauth_access_tokens` (`refresh_id`);
--> statement-breakpoint
CREATE INDEX `app_oauth_access_expiry` ON `app_oauth_access_tokens` (`expires_at`);
--> statement-breakpoint
CREATE TABLE `app_oauth_consents` (
	`id` text PRIMARY KEY NOT NULL,
	`client_id` text NOT NULL,
	`user_id` text,
	`reference_id` text,
	`resources` text,
	`requested_user_info_claims` text,
	`scopes` text NOT NULL,
	`created_at` integer NOT NULL,
	`updated_at` integer NOT NULL,
	FOREIGN KEY (`client_id`) REFERENCES `app_oauth_clients`(`client_id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`user_id`) REFERENCES `users`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE INDEX `app_oauth_consent_client` ON `app_oauth_consents` (`client_id`);
--> statement-breakpoint
CREATE INDEX `app_oauth_consent_user` ON `app_oauth_consents` (`user_id`);
--> statement-breakpoint
CREATE TABLE `oauth_resources` (
	`id` text PRIMARY KEY NOT NULL,
	`identifier` text NOT NULL,
	`name` text NOT NULL,
	`access_token_ttl` integer,
	`refresh_token_ttl` integer,
	`signing_algorithm` text,
	`signing_key_id` text,
	`allowed_scopes` text,
	`custom_claims` text,
	`dpop_bound_access_tokens_required` integer DEFAULT false,
	`disabled` integer DEFAULT false,
	`created_at` integer,
	`updated_at` integer,
	`policy_version` integer DEFAULT 1,
	`metadata` text
);
--> statement-breakpoint
CREATE UNIQUE INDEX `oauth_resources_identifier_unique` ON `oauth_resources` (`identifier`);
--> statement-breakpoint
CREATE TABLE `oauth_client_resources` (
	`id` text PRIMARY KEY NOT NULL,
	`client_id` text NOT NULL,
	`resource_id` text NOT NULL,
	`metadata` text,
	`created_at` integer,
	FOREIGN KEY (`client_id`) REFERENCES `app_oauth_clients`(`client_id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`resource_id`) REFERENCES `oauth_resources`(`identifier`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE INDEX `oauth_client_resources_client` ON `oauth_client_resources` (`client_id`);
--> statement-breakpoint
CREATE INDEX `oauth_client_resources_resource` ON `oauth_client_resources` (`resource_id`);
--> statement-breakpoint
CREATE TABLE `oauth_client_assertions` (
	`id` text PRIMARY KEY NOT NULL,
	`expires_at` integer NOT NULL
);
--> statement-breakpoint
CREATE TABLE `app_auth_revocations` (
	`user_id` text NOT NULL,
	`client_id` text NOT NULL,
	`sequence_cutoff` integer NOT NULL,
	`last_consent_id` text NOT NULL,
	`mutation_id` text NOT NULL,
	`updated_at` integer NOT NULL,
	PRIMARY KEY(`user_id`, `client_id`),
	FOREIGN KEY (`user_id`) REFERENCES `users`(`id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`client_id`) REFERENCES `app_oauth_clients`(`client_id`) ON UPDATE no action ON DELETE cascade
);
