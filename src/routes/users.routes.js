// src/routes/users.routes.js

import { Router } from "express";
import { resolveTenant } from "#middlewares";
import { userMeControllers } from "#controllers";

export const usersRouter = Router();

usersRouter.use(resolveTenant);

// Public profile lookup by username (respects profile_visibility & 30-day username redirects)
usersRouter.get("/:username", userMeControllers.getPublicProfile);
