hey, lets first discuss what features should we add in the apps router.

### dev apps features
the apps routes are protected routes. 
#### create 
- post /api/v1/dev/apps: devs can create a new application
#### read
- get /api/v1/dev/apps: devs can see all top level information about their available applications, not full informations. (e.g. appname, appId)
- get /api/v1/dev/apps/:appId: devs can see full information about a particular application.
#### update
- patch /api/v1/dev/apps/:appId: devs can update app information e.g.: app_name etc
- patch /api/v1/dev/apps/:appId: devs can update app information e.g.: app_name etc
#### delete
- delete /api/v1/dev/apps/:appId: devs can delete a particular app.
- delete /api/v1/dev/apps: devs can delete all apps if they want.

and i am confused about the environment part, idk what featues should be there for the apps environment.

- yes, for batch1 only: go ahead with Batch 1 (GET, PATCH, and rotate-secret) and defer oauth/:provider to the OAuth batch.
- delete all apps and deleting any individual app should require the developers permission, otp based. (just like we did for the delete account for the developer). 
- (Tip: you can accept either the UUID :envId or development / production in that path parameter — supporting development / production makes the API much friendlier to use!) - ok, implement it like this then.
- (Optional later: POST /api/v1/dev/apps/:appId/restore if you want soft-deleted apps to be recoverable within a grace window.) - yes, same grace window system like deleting a dev account, 30 days window, the dev can recover if they want.
- Soft-delete + slug reuse: In 001_initial_dev_schema.sql, UNIQUE (developer_id, slug) also blocks reusing a deleted app's slug. If you want devs to reuse slugs after deleting an app, we can either switch that to a partial unique index (WHERE deleted_at IS NULL) or append a suffix to slug on soft-delete. - i want the slugs to be re-usable if the app has been  completely deleted (30 days grace windows expires, withing that gracewindow the slug can not be reused).

i am happy with the rest of the suggested routes, not start working.