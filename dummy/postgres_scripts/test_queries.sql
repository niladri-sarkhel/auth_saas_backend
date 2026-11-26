-- Active: 1795359947666@@localhost@5432@auth_saas_db
SELECT
    *
FROM
    developers;

DELETE FROM developers
WHERE
    lower(email) = lower('dev.two@email.com');

DELETE FROM public.developers
WHERE
    1 = 1;

;