// src/routes/dev_routes/apps.routes.js

import { Router } from "express";
import { devAppsControllers, devUsersControllers } from "#controllers";
import { requireDevAuth } from "#middlewares";

export const appsRouter = Router();

appsRouter.use(requireDevAuth);

// Bulk deletion OTP request (must come before /:appId parameterized routes)
appsRouter.post("/delete/request-otp", devAppsControllers.requestDeleteAllAppsOtp);

// Application collection routes
appsRouter.post("/", devAppsControllers.createApp);
appsRouter.get("/", devAppsControllers.listApps);
appsRouter.delete("/", devAppsControllers.verifyDeleteAllApps);

// Single application routes
appsRouter.get("/:appId", devAppsControllers.getAppById);
appsRouter.patch("/:appId", devAppsControllers.updateApp);
appsRouter.post("/:appId/delete/request-otp", devAppsControllers.requestDeleteAppOtp);
appsRouter.delete("/:appId", devAppsControllers.verifyDeleteApp);
appsRouter.post("/:appId/restore", devAppsControllers.restoreApp);

// Application environment routes (:envId accepts UUID or 'development' | 'production')
appsRouter.get("/:appId/environments", devAppsControllers.listEnvironments);
appsRouter.get("/:appId/environments/:envId", devAppsControllers.getEnvironment);
appsRouter.patch("/:appId/environments/:envId", devAppsControllers.updateEnvironment);
appsRouter.post(
    "/:appId/environments/:envId/rotate-secret",
    devAppsControllers.rotateEnvironmentSecret,
);

// Developer control-plane end-user & session management (Batch 4)
appsRouter.get(
    "/:appId/environments/:envId/users",
    devUsersControllers.listEnvUsers,
);
appsRouter.get(
    "/:appId/environments/:envId/users/:userId",
    devUsersControllers.getEnvUser,
);
appsRouter.patch(
    "/:appId/environments/:envId/users/:userId/status",
    devUsersControllers.updateEnvUserStatus,
);
appsRouter.get(
    "/:appId/environments/:envId/users/:userId/sessions",
    devUsersControllers.listEnvUserSessions,
);
appsRouter.delete(
    "/:appId/environments/:envId/users/:userId/sessions",
    devUsersControllers.revokeAllEnvUserSessions,
);
appsRouter.delete(
    "/:appId/environments/:envId/users/:userId/sessions/:sessionId",
    devUsersControllers.revokeEnvUserSession,
);
appsRouter.delete(
    "/:appId/environments/:envId/users/:userId",
    devUsersControllers.deleteEnvUser,
);
