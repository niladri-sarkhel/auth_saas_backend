// src/routes/api.v1.router.js

import express from "express";

import { testRouter } from "./test.routes.js";
import { authRouter } from "./auth.routes.js";
import { userMeRouter } from "./me.routes.js";
import { usersRouter } from "./users.routes.js";
import { devRouter } from "./dev_routes/index.js";

export const apiV1Router = express.Router();
apiV1Router.use("/test", testRouter);
apiV1Router.use("/auth", authRouter);
apiV1Router.use("/me", userMeRouter);
apiV1Router.use("/users", usersRouter);
apiV1Router.use("/dev", devRouter);