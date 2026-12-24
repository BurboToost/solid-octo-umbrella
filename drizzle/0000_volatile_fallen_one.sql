CREATE TABLE "rate_limit_buckets" (
	"key_hash" text NOT NULL,
	"action" text NOT NULL,
	"window_start" timestamp with time zone NOT NULL,
	"count" integer NOT NULL,
	CONSTRAINT "rate_limit_buckets_key_hash_action_window_start_pk" PRIMARY KEY("key_hash","action","window_start")
);
--> statement-breakpoint
CREATE TABLE "verifications" (
	"id" uuid PRIMARY KEY NOT NULL,
	"origin" text NOT NULL,
	"session_hash" text NOT NULL,
	"status" text NOT NULL,
	"created_at" timestamp with time zone NOT NULL,
	"expires_at" timestamp with time zone NOT NULL,
	"verified_at" timestamp with time zone,
	"check_in_flight_until" timestamp with time zone,
	CONSTRAINT "verifications_status_check" CHECK ("verifications"."status" in ('pending','verified'))
);
--> statement-breakpoint
CREATE INDEX "rate_limit_buckets_window_start_idx" ON "rate_limit_buckets" USING btree ("window_start");--> statement-breakpoint
CREATE INDEX "verifications_session_origin_status_idx" ON "verifications" USING btree ("session_hash","origin","status");--> statement-breakpoint
CREATE INDEX "verifications_expires_at_idx" ON "verifications" USING btree ("expires_at");