// src/services/dev_services/apps.services.js

import crypto from "node:crypto";
import bcrypt from "bcrypt";

import { env, pool, redis } from "#config";
import {
    BadRequestError,
    ConflictError,
    ExpiredSessionError,
    ForbiddenError,
    NotFoundError,
    TooManyRequestsError,
    UnauthorizedError,
} from "#errors";
import { MailService } from "#services";
import { generateOTP } from "#utils";

const UUID_REGEX =
    /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const ENV_TYPES = ["development", "production"];

export class DevAppsServicesClass {
    _otpHash = (otp) =>
        crypto.createHash("sha256").update(String(otp)).digest("hex");

    _deleteAppOtpKey = (developerId, appId) =>
        `dev:apps:delete:otp:${developerId}:${appId}`;

    _deleteAllAppsOtpKey = (developerId) =>
        `dev:apps:delete_all:otp:${developerId}`;

    _tenantCacheKey = (publishableKey) => `tenant:pk:${publishableKey}`;

    _assertUuid = (value, label = "ID") => {
        if (typeof value !== "string" || !UUID_REGEX.test(value.trim())) {
            throw new BadRequestError({
                message: `Invalid ${label} format`,
            });
        }
        return value.trim();
    };

    _parseEnvIdentifier = (envId) => {
        if (typeof envId !== "string" || !envId.trim()) {
            throw new BadRequestError({
                message:
                    "Environment identifier must be a valid UUID, 'development', or 'production'",
            });
        }

        const trimmed = envId.trim();
        const lower = trimmed.toLowerCase();
        if (ENV_TYPES.includes(lower)) {
            return { by: "env_type", value: lower };
        }
        if (UUID_REGEX.test(trimmed)) {
            return { by: "id", value: trimmed };
        }

        throw new BadRequestError({
            message:
                "Environment identifier must be a valid UUID, 'development', or 'production'",
        });
    };

    _slugify = (name) => {
        const base = String(name || "")
            .trim()
            .toLowerCase()
            .replace(/[^a-z0-9]+/g, "-")
            .replace(/^-+|-+$/g, "")
            .slice(0, 100);

        if (base.length >= 2) {
            return base;
        }
        return `app-${crypto.randomBytes(4).toString("hex")}`;
    };

    _generateEnvCredentials = (envType) => {
        const tag = envType === "production" ? "live" : "test";
        // pk_test_ / pk_live_ (8 chars) + 32 hex chars = 40 chars (fits VARCHAR(64))
        const publishableKey = `pk_${tag}_${crypto.randomBytes(16).toString("hex")}`;
        // sk_test_ / sk_live_ (8 chars) + 48 hex chars = 56 chars (192 bits entropy)
        const rawSecretKey = `sk_${tag}_${crypto.randomBytes(24).toString("hex")}`;
        const secretKeyHash = crypto
            .createHash("sha256")
            .update(rawSecretKey)
            .digest("hex");
        // First 16 chars (fits VARCHAR(16))
        const secretKeyPrefix = rawSecretKey.slice(0, 16);

        return {
            publishableKey,
            rawSecretKey,
            secretKeyHash,
            secretKeyPrefix,
        };
    };

    _invalidateTenantCache = async (publishableKeys = []) => {
        const keys = publishableKeys
            .filter(Boolean)
            .map((pk) => this._tenantCacheKey(pk));
        if (keys.length > 0) {
            await redis.del(...keys);
        }
    };

    /**
     * Permanently deletes any applications belonging to this developer whose
     * 30-day deletion grace period has already expired, freeing their slugs
     * for reuse.
     */
    _purgeExpiredDeletedApps = async (clientOrPool, developerId) => {
        const { rows: expiredEnvs } = await clientOrPool.query(
            `SELECT ae.publishable_key
             FROM app_environments ae
             JOIN applications a ON a.id = ae.application_id
             WHERE a.developer_id = $1
               AND a.deleted_at IS NOT NULL
               AND a.deletion_scheduled_for <= NOW()`,
            [developerId],
        );

        const { rowCount } = await clientOrPool.query(
            `DELETE FROM applications
             WHERE developer_id = $1
               AND deleted_at IS NOT NULL
               AND deletion_scheduled_for <= NOW()`,
            [developerId],
        );

        if (rowCount > 0 && expiredEnvs.length > 0) {
            await this._invalidateTenantCache(
                expiredEnvs.map((r) => r.publishable_key),
            );
        }

        return rowCount;
    };

    _getActiveDeveloper = async (developerId) => {
        const { rows } = await pool.query(
            `SELECT id, email, password_hash, account_status
             FROM developers
             WHERE id = $1
             LIMIT 1`,
            [developerId],
        );
        const dev = rows[0];
        if (!dev) {
            throw new NotFoundError({ message: "Developer account not found" });
        }
        if (dev.account_status !== "active") {
            throw new ForbiddenError({
                message: `Developer account is ${dev.account_status}`,
            });
        }
        return dev;
    };

    _verifyDeveloperPassword = async (dev, plainPassword) => {
        const isMatch = await bcrypt.compare(plainPassword, dev.password_hash);
        if (!isMatch) {
            throw new UnauthorizedError({ message: "Invalid password" });
        }
    };

    _verifyOtpRecord = async (
        redisKey,
        otp,
        {
            expiredMessage = "OTP has expired or was not requested",
            invalidMessage = "Invalid OTP",
        } = {},
    ) => {
        const raw = await redis.get(redisKey);
        if (!raw) {
            throw new ExpiredSessionError({ message: expiredMessage });
        }

        const record = JSON.parse(raw);

        if (record.attempts >= env.MAX_OTP_ATTEMPTS) {
            await redis.del(redisKey);
            throw new TooManyRequestsError({
                message:
                    "Maximum OTP verification attempts exceeded. Please request a new OTP.",
            });
        }

        if (this._otpHash(otp) !== record.otpHash) {
            record.attempts += 1;
            const ttl = await redis.ttl(redisKey);
            if (ttl > 0) {
                await redis.set(redisKey, JSON.stringify(record), "EX", ttl);
            }
            throw new BadRequestError({ message: invalidMessage });
        }

        return record;
    };

    _maskOauthCredentials = (oauthCredentials = {}) => {
        const creds =
            oauthCredentials && typeof oauthCredentials === "object"
                ? oauthCredentials
                : {};
        const providers = {};
        for (const provider of ["google", "github", "facebook"]) {
            const entry = creds[provider];
            providers[provider] = {
                configured: Boolean(
                    entry &&
                        typeof entry === "object" &&
                        Object.keys(entry).length > 0,
                ),
            };
        }
        return providers;
    };

    _formatEnvironment = (row, { rawSecretKey } = {}) => {
        const formatted = {
            id: row.id,
            applicationId: row.application_id,
            envType: row.env_type,
            publishableKey: row.publishable_key,
            secretKeyPrefix: row.secret_key_prefix,
            allowedOrigins: row.allowed_origins || [],
            redirectUris: row.redirect_uris || [],
            authConfig: row.auth_config,
            oauthProviders: this._maskOauthCredentials(row.oauth_credentials),
            createdAt: row.created_at,
            updatedAt: row.updated_at,
        };

        if (rawSecretKey) {
            formatted.secretKey = rawSecretKey;
        }

        return formatted;
    };

    _formatAppSummary = (row) => ({
        id: row.id,
        name: row.name,
        slug: row.slug,
        description: row.description,
        status: row.deleted_at ? "pending_deletion" : "active",
        deletedAt: row.deleted_at,
        deletionScheduledFor: row.deletion_scheduled_for,
        createdAt: row.created_at,
        updatedAt: row.updated_at,
    });

    _formatAppDetail = (row, envRows = [], rawSecretsByEnvId = {}) => ({
        ...this._formatAppSummary(row),
        environments: envRows.map((e) =>
            this._formatEnvironment(e, {
                rawSecretKey: rawSecretsByEnvId[e.id],
            }),
        ),
    });

    _deepMergeAuthConfig = (existing = {}, patch = {}) => {
        const current = existing && typeof existing === "object" ? existing : {};
        const next = { ...current };

        if (patch.methods) {
            next.methods = {
                ...(current.methods || {}),
                ...patch.methods,
            };
            if (patch.methods.oauth) {
                next.methods.oauth = {
                    ...(current.methods?.oauth || {}),
                    ...patch.methods.oauth,
                };
            }
        }

        if (patch.username) {
            next.username = {
                ...(current.username || {}),
                ...patch.username,
            };
        }

        if (patch.mfa) {
            next.mfa = {
                ...(current.mfa || {}),
                ...patch.mfa,
            };
        }

        if (patch.session) {
            next.session = {
                ...(current.session || {}),
                ...patch.session,
            };
        }

        return next;
    };

    _loadOwnedApp = async (clientOrPool, { developerId, appId }) => {
        const validAppId = this._assertUuid(appId, "application ID");
        await this._purgeExpiredDeletedApps(clientOrPool, developerId);

        const { rows } = await clientOrPool.query(
            `SELECT id, developer_id, name, slug, description,
                    deleted_at, deletion_scheduled_for, created_at, updated_at
             FROM applications
             WHERE id = $1 AND developer_id = $2
             LIMIT 1`,
            [validAppId, developerId],
        );

        const app = rows[0];
        if (!app) {
            throw new NotFoundError({ message: "Application not found" });
        }

        return app;
    };

    _ensureAppActive = (app) => {
        if (app.deleted_at) {
            throw new ForbiddenError({
                message:
                    "Application is scheduled for deletion. Restore it first to perform this action.",
            });
        }
    };

    _loadOwnedEnvironment = async (
        clientOrPool,
        { developerId, appId, envId, requireActiveApp = true },
    ) => {
        const app = await this._loadOwnedApp(clientOrPool, { developerId, appId });
        if (requireActiveApp) {
            this._ensureAppActive(app);
        }

        const selector = this._parseEnvIdentifier(envId);
        const whereCol = selector.by === "env_type" ? "env_type" : "id";

        const { rows } = await clientOrPool.query(
            `SELECT id, application_id, env_type, publishable_key,
                    secret_key_prefix, allowed_origins, redirect_uris,
                    auth_config, oauth_credentials, created_at, updated_at
             FROM app_environments
             WHERE application_id = $1 AND ${whereCol} = $2
             LIMIT 1`,
            [app.id, selector.value],
        );

        const environment = rows[0];
        if (!environment) {
            throw new NotFoundError({
                message: "Application environment not found",
            });
        }

        return { app, environment };
    };

    // =========================================================================
    // 1. APPLICATION CRUD
    // =========================================================================

    createApp = async ({ developerId, name, slug, description = null }) => {
        const resolvedSlug = slug || this._slugify(name);
        const normalizedDescription =
            description === "" || description === undefined ? null : description;

        const client = await pool.connect();
        try {
            await client.query("BEGIN");

            // Free slugs from any apps whose 30-day deletion grace window has expired
            await this._purgeExpiredDeletedApps(client, developerId);

            const dupCheck = await client.query(
                `SELECT id, deleted_at, deletion_scheduled_for
                 FROM applications
                 WHERE developer_id = $1 AND slug = $2
                 LIMIT 1`,
                [developerId, resolvedSlug],
            );

            if (dupCheck.rows.length > 0) {
                await client.query("ROLLBACK");
                const existing = dupCheck.rows[0];
                throw new ConflictError({
                    message: existing.deleted_at
                        ? `Slug '${resolvedSlug}' is reserved by an application pending deletion until ${new Date(existing.deletion_scheduled_for).toISOString()}`
                        : `An application with slug '${resolvedSlug}' already exists`,
                });
            }

            const { rows: appRows } = await client.query(
                `INSERT INTO applications (developer_id, name, slug, description)
                 VALUES ($1, $2, $3, $4)
                 RETURNING id, developer_id, name, slug, description,
                           deleted_at, deletion_scheduled_for, created_at, updated_at`,
                [developerId, name, resolvedSlug, normalizedDescription],
            );

            const app = appRows[0];
            const envRows = [];
            const rawSecretsByEnvId = {};

            for (const envType of ENV_TYPES) {
                const creds = this._generateEnvCredentials(envType);
                const { rows: createdEnvRows } = await client.query(
                    `INSERT INTO app_environments (
                         application_id,
                         env_type,
                         publishable_key,
                         secret_key_hash,
                         secret_key_prefix
                     )
                     VALUES ($1, $2, $3, $4, $5)
                     RETURNING id, application_id, env_type, publishable_key,
                               secret_key_prefix, allowed_origins, redirect_uris,
                               auth_config, oauth_credentials, created_at, updated_at`,
                    [
                        app.id,
                        envType,
                        creds.publishableKey,
                        creds.secretKeyHash,
                        creds.secretKeyPrefix,
                    ],
                );
                const envRow = createdEnvRows[0];
                envRows.push(envRow);
                rawSecretsByEnvId[envRow.id] = creds.rawSecretKey;
            }

            await client.query("COMMIT");

            return {
                application: this._formatAppDetail(app, envRows, rawSecretsByEnvId),
                message:
                    "Application created with development and production environments. Store the secret keys now — they will not be shown again.",
            };
        } catch (err) {
            await client.query("ROLLBACK");
            throw err;
        } finally {
            client.release();
        }
    };

    listApps = async ({ developerId, includeDeleted = false }) => {
        await this._purgeExpiredDeletedApps(pool, developerId);

        const query = includeDeleted
            ? `SELECT id, name, slug, description, deleted_at, deletion_scheduled_for,
                      created_at, updated_at
               FROM applications
               WHERE developer_id = $1
               ORDER BY created_at DESC`
            : `SELECT id, name, slug, description, deleted_at, deletion_scheduled_for,
                      created_at, updated_at
               FROM applications
               WHERE developer_id = $1 AND deleted_at IS NULL
               ORDER BY created_at DESC`;

        const { rows } = await pool.query(query, [developerId]);

        return {
            applications: rows.map((row) => this._formatAppSummary(row)),
            count: rows.length,
        };
    };

    getAppById = async ({ developerId, appId }) => {
        const app = await this._loadOwnedApp(pool, { developerId, appId });

        const { rows: envRows } = await pool.query(
            `SELECT id, application_id, env_type, publishable_key,
                    secret_key_prefix, allowed_origins, redirect_uris,
                    auth_config, oauth_credentials, created_at, updated_at
             FROM app_environments
             WHERE application_id = $1
             ORDER BY CASE env_type WHEN 'development' THEN 1 ELSE 2 END`,
            [app.id],
        );

        return {
            application: this._formatAppDetail(app, envRows),
        };
    };

    updateApp = async ({ developerId, appId, name, slug, description }) => {
        const client = await pool.connect();
        try {
            await client.query("BEGIN");

            const app = await this._loadOwnedApp(client, { developerId, appId });
            this._ensureAppActive(app);

            if (slug !== undefined && slug !== app.slug) {
                const dup = await client.query(
                    `SELECT id, deleted_at, deletion_scheduled_for
                     FROM applications
                     WHERE developer_id = $1 AND slug = $2 AND id <> $3
                     LIMIT 1`,
                    [developerId, slug, app.id],
                );
                if (dup.rows.length > 0) {
                    await client.query("ROLLBACK");
                    const existing = dup.rows[0];
                    throw new ConflictError({
                        message: existing.deleted_at
                            ? `Slug '${slug}' is reserved by an application pending deletion until ${new Date(existing.deletion_scheduled_for).toISOString()}`
                            : `An application with slug '${slug}' already exists`,
                    });
                }
            }

            const nextName = name !== undefined ? name : app.name;
            const nextSlug = slug !== undefined ? slug : app.slug;
            const nextDescription =
                description !== undefined
                    ? description === ""
                        ? null
                        : description
                    : app.description;

            const { rows } = await client.query(
                `UPDATE applications
                 SET name = $2,
                     slug = $3,
                     description = $4,
                     updated_at = NOW()
                 WHERE id = $1 AND developer_id = $5 AND deleted_at IS NULL
                 RETURNING id, developer_id, name, slug, description,
                           deleted_at, deletion_scheduled_for, created_at, updated_at`,
                [app.id, nextName, nextSlug, nextDescription, developerId],
            );

            await client.query("COMMIT");

            return {
                application: this._formatAppSummary(rows[0]),
                message: "Application updated successfully",
            };
        } catch (err) {
            await client.query("ROLLBACK");
            throw err;
        } finally {
            client.release();
        }
    };

    // =========================================================================
    // 2. OTP-PROTECTED APPLICATION DELETION (30-DAY GRACE PERIOD) & RESTORE
    // =========================================================================

    requestDeleteAppOtp = async ({ developerId, appId, password }) => {
        const dev = await this._getActiveDeveloper(developerId);
        await this._verifyDeveloperPassword(dev, password);

        const app = await this._loadOwnedApp(pool, { developerId, appId });
        this._ensureAppActive(app);

        const otp = generateOTP({ length: 6, asString: true });
        const otpKey = this._deleteAppOtpKey(dev.id, app.id);

        await redis.set(
            otpKey,
            JSON.stringify({
                appId: app.id,
                otpHash: this._otpHash(otp),
                attempts: 0,
            }),
            "EX",
            env.OTP_TTL_SECONDS,
        );

        await MailService.sendEmail({
            to: dev.email,
            otp,
            subject: `Confirm deletion of application "${app.name}"`,
            purposeText: `schedule application "${app.name}" (${app.slug}) for ${env.DELETION_GRACE_DAYS}-day deletion`,
            expiryMinutes: Math.ceil(env.OTP_TTL_SECONDS / 60),
        });

        return {
            appId: app.id,
            expiresInSeconds: env.OTP_TTL_SECONDS,
            message: `A verification OTP has been sent to your email to confirm deletion of "${app.name}"`,
        };
    };

    verifyDeleteApp = async ({ developerId, appId, otp }) => {
        const app = await this._loadOwnedApp(pool, { developerId, appId });
        this._ensureAppActive(app);

        const otpKey = this._deleteAppOtpKey(developerId, app.id);
        await this._verifyOtpRecord(otpKey, otp, {
            expiredMessage:
                "Application deletion OTP has expired or was not requested",
            invalidMessage: "Invalid OTP",
        });

        const deletedAt = new Date();
        const deletionScheduledFor = new Date(
            deletedAt.getTime() + env.DELETION_GRACE_DAYS * 24 * 60 * 60 * 1000,
        );

        const client = await pool.connect();
        try {
            await client.query("BEGIN");

            const { rows: envRows } = await client.query(
                `SELECT publishable_key FROM app_environments WHERE application_id = $1`,
                [app.id],
            );

            const { rows } = await client.query(
                `UPDATE applications
                 SET deleted_at = $2,
                     deletion_scheduled_for = $3,
                     updated_at = NOW()
                 WHERE id = $1 AND developer_id = $4 AND deleted_at IS NULL
                 RETURNING id, name, slug, description, deleted_at,
                           deletion_scheduled_for, created_at, updated_at`,
                [app.id, deletedAt, deletionScheduledFor, developerId],
            );

            if (rows.length === 0) {
                await client.query("ROLLBACK");
                throw new BadRequestError({
                    message: "Application is already scheduled for deletion",
                });
            }

            await client.query("COMMIT");
            await redis.del(otpKey);
            await this._invalidateTenantCache(
                envRows.map((r) => r.publishable_key),
            );

            return {
                application: this._formatAppSummary(rows[0]),
                message: `Application "${rows[0].name}" scheduled for permanent deletion on ${rows[0].deletion_scheduled_for.toISOString()}. You can restore it before then; its slug remains reserved during the ${env.DELETION_GRACE_DAYS}-day grace period.`,
            };
        } catch (err) {
            await client.query("ROLLBACK");
            throw err;
        } finally {
            client.release();
        }
    };

    requestDeleteAllAppsOtp = async ({ developerId, password }) => {
        const dev = await this._getActiveDeveloper(developerId);
        await this._verifyDeveloperPassword(dev, password);
        await this._purgeExpiredDeletedApps(pool, developerId);

        const { rows } = await pool.query(
            `SELECT COUNT(*)::int AS count
             FROM applications
             WHERE developer_id = $1 AND deleted_at IS NULL`,
            [developerId],
        );

        const activeCount = rows[0]?.count ?? 0;
        if (activeCount === 0) {
            throw new BadRequestError({
                message: "No active applications found to delete",
            });
        }

        const otp = generateOTP({ length: 6, asString: true });
        const otpKey = this._deleteAllAppsOtpKey(dev.id);

        await redis.set(
            otpKey,
            JSON.stringify({
                otpHash: this._otpHash(otp),
                attempts: 0,
            }),
            "EX",
            env.OTP_TTL_SECONDS,
        );

        await MailService.sendEmail({
            to: dev.email,
            otp,
            subject: `Confirm deletion of all ${activeCount} applications`,
            purposeText: `schedule all ${activeCount} active applications for ${env.DELETION_GRACE_DAYS}-day deletion`,
            expiryMinutes: Math.ceil(env.OTP_TTL_SECONDS / 60),
        });

        return {
            activeAppCount: activeCount,
            expiresInSeconds: env.OTP_TTL_SECONDS,
            message: `A verification OTP has been sent to your email to confirm deleting all ${activeCount} active application(s)`,
        };
    };

    verifyDeleteAllApps = async ({ developerId, otp }) => {
        await this._purgeExpiredDeletedApps(pool, developerId);

        const otpKey = this._deleteAllAppsOtpKey(developerId);
        await this._verifyOtpRecord(otpKey, otp, {
            expiredMessage:
                "Bulk application deletion OTP has expired or was not requested",
            invalidMessage: "Invalid OTP",
        });

        const deletedAt = new Date();
        const deletionScheduledFor = new Date(
            deletedAt.getTime() + env.DELETION_GRACE_DAYS * 24 * 60 * 60 * 1000,
        );

        const client = await pool.connect();
        try {
            await client.query("BEGIN");

            const { rows: envRows } = await client.query(
                `SELECT ae.publishable_key
                 FROM app_environments ae
                 JOIN applications a ON a.id = ae.application_id
                 WHERE a.developer_id = $1 AND a.deleted_at IS NULL`,
                [developerId],
            );

            const { rows: updatedApps } = await client.query(
                `UPDATE applications
                 SET deleted_at = $2,
                     deletion_scheduled_for = $3,
                     updated_at = NOW()
                 WHERE developer_id = $1 AND deleted_at IS NULL
                 RETURNING id, name, slug, description, deleted_at,
                           deletion_scheduled_for, created_at, updated_at`,
                [developerId, deletedAt, deletionScheduledFor],
            );

            if (updatedApps.length === 0) {
                await client.query("ROLLBACK");
                await redis.del(otpKey);
                throw new BadRequestError({
                    message: "No active applications found to delete",
                });
            }

            await client.query("COMMIT");
            await redis.del(otpKey);
            await this._invalidateTenantCache(
                envRows.map((r) => r.publishable_key),
            );

            return {
                deletedCount: updatedApps.length,
                deletionScheduledFor: deletionScheduledFor.toISOString(),
                applications: updatedApps.map((row) =>
                    this._formatAppSummary(row),
                ),
                message: `Scheduled ${updatedApps.length} application(s) for permanent deletion on ${deletionScheduledFor.toISOString()}. You can restore them within ${env.DELETION_GRACE_DAYS} days.`,
            };
        } catch (err) {
            await client.query("ROLLBACK");
            throw err;
        } finally {
            client.release();
        }
    };

    restoreApp = async ({ developerId, appId }) => {
        const validAppId = this._assertUuid(appId, "application ID");

        const client = await pool.connect();
        let committed = false;
        try {
            await client.query("BEGIN");

            const { rows } = await client.query(
                `SELECT id, developer_id, name, slug, description,
                        deleted_at, deletion_scheduled_for, created_at, updated_at
                 FROM applications
                 WHERE id = $1 AND developer_id = $2
                 LIMIT 1`,
                [validAppId, developerId],
            );

            const app = rows[0];
            if (!app) {
                throw new NotFoundError({ message: "Application not found" });
            }

            if (!app.deleted_at) {
                throw new BadRequestError({
                    message: "Application is not in a pending deletion state",
                });
            }

            if (
                app.deletion_scheduled_for &&
                new Date(app.deletion_scheduled_for) <= new Date()
            ) {
                const { rows: envRows } = await client.query(
                    `SELECT publishable_key FROM app_environments WHERE application_id = $1`,
                    [app.id],
                );
                await client.query(`DELETE FROM applications WHERE id = $1`, [
                    app.id,
                ]);
                await client.query("COMMIT");
                committed = true;
                await this._invalidateTenantCache(
                    envRows.map((r) => r.publishable_key),
                );
                throw new ForbiddenError({
                    message: `The ${env.DELETION_GRACE_DAYS}-day recovery window has expired and the application has been permanently deleted.`,
                });
            }

            const { rows: restoredRows } = await client.query(
                `UPDATE applications
                 SET deleted_at = NULL,
                     deletion_scheduled_for = NULL,
                     updated_at = NOW()
                 WHERE id = $1 AND developer_id = $2 AND deleted_at IS NOT NULL
                 RETURNING id, developer_id, name, slug, description,
                           deleted_at, deletion_scheduled_for, created_at, updated_at`,
                [app.id, developerId],
            );

            await client.query("COMMIT");
            committed = true;

            return {
                application: this._formatAppSummary(restoredRows[0]),
                message: `Application "${restoredRows[0].name}" has been restored and is active again.`,
            };
        } catch (err) {
            if (!committed) {
                await client.query("ROLLBACK");
            }
            throw err;
        } finally {
            client.release();
        }
    };

    // =========================================================================
    // 3. APPLICATION ENVIRONMENTS (Batch 1: GET, PATCH, rotate-secret)
    // =========================================================================

    listEnvironments = async ({ developerId, appId }) => {
        const app = await this._loadOwnedApp(pool, { developerId, appId });

        const { rows } = await pool.query(
            `SELECT id, application_id, env_type, publishable_key,
                    secret_key_prefix, allowed_origins, redirect_uris,
                    auth_config, oauth_credentials, created_at, updated_at
             FROM app_environments
             WHERE application_id = $1
             ORDER BY CASE env_type WHEN 'development' THEN 1 ELSE 2 END`,
            [app.id],
        );

        return {
            applicationId: app.id,
            environments: rows.map((row) => this._formatEnvironment(row)),
        };
    };

    getEnvironment = async ({ developerId, appId, envId }) => {
        const { environment } = await this._loadOwnedEnvironment(pool, {
            developerId,
            appId,
            envId,
            requireActiveApp: false,
        });

        return {
            environment: this._formatEnvironment(environment),
        };
    };

    updateEnvironment = async ({
        developerId,
        appId,
        envId,
        allowedOrigins,
        redirectUris,
        authConfig,
    }) => {
        const { environment } = await this._loadOwnedEnvironment(pool, {
            developerId,
            appId,
            envId,
            requireActiveApp: true,
        });

        const nextAllowedOrigins =
            allowedOrigins !== undefined
                ? [...new Set(allowedOrigins)]
                : environment.allowed_origins;

        const nextRedirectUris =
            redirectUris !== undefined
                ? [...new Set(redirectUris)]
                : environment.redirect_uris;

        const nextAuthConfig =
            authConfig !== undefined
                ? this._deepMergeAuthConfig(environment.auth_config, authConfig)
                : environment.auth_config;

        const { rows } = await pool.query(
            `UPDATE app_environments
             SET allowed_origins = $2,
                 redirect_uris = $3,
                 auth_config = $4::jsonb,
                 updated_at = NOW()
             WHERE id = $1
             RETURNING id, application_id, env_type, publishable_key,
                       secret_key_prefix, allowed_origins, redirect_uris,
                       auth_config, oauth_credentials, created_at, updated_at`,
            [
                environment.id,
                nextAllowedOrigins,
                nextRedirectUris,
                JSON.stringify(nextAuthConfig),
            ],
        );

        await this._invalidateTenantCache([environment.publishable_key]);

        return {
            environment: this._formatEnvironment(rows[0]),
            message: `${rows[0].env_type} environment configuration updated`,
        };
    };

    rotateEnvironmentSecret = async ({ developerId, appId, envId }) => {
        const { environment } = await this._loadOwnedEnvironment(pool, {
            developerId,
            appId,
            envId,
            requireActiveApp: true,
        });

        const { rawSecretKey, secretKeyHash, secretKeyPrefix } =
            this._generateEnvCredentials(environment.env_type);

        const { rows } = await pool.query(
            `UPDATE app_environments
             SET secret_key_hash = $2,
                 secret_key_prefix = $3,
                 updated_at = NOW()
             WHERE id = $1
             RETURNING id, application_id, env_type, publishable_key,
                       secret_key_prefix, allowed_origins, redirect_uris,
                       auth_config, oauth_credentials, created_at, updated_at`,
            [environment.id, secretKeyHash, secretKeyPrefix],
        );

        await this._invalidateTenantCache([environment.publishable_key]);

        return {
            environment: this._formatEnvironment(rows[0], { rawSecretKey }),
            message: `Rotated ${rows[0].env_type} secret key. Store the new secret key now — it will not be shown again.`,
        };
    };
}

export const devAppsServices = new DevAppsServicesClass();
