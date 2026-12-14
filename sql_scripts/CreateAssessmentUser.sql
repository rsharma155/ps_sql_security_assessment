/*
  SQL Security Assessment - least-privilege assessment login (sample)

  Run as a privileged admin on the TARGET instance.
  Replace the login name / password before use.
  Prefer Windows Authentication in domain environments:

    CREATE LOGIN [DOMAIN\SqlSecAssess] FROM WINDOWS;
    -- then skip the SQL login / password portion below.
*/

USE [master];
GO

-- === Option A: SQL login (lab / non-domain) ===
IF NOT EXISTS (SELECT 1 FROM sys.server_principals WHERE name = N'SqlSecAssess')
BEGIN
    CREATE LOGIN [SqlSecAssess]
        WITH PASSWORD = N'ChangeMe_Complex_P@ssw0rd!',
             CHECK_POLICY = ON,
             CHECK_EXPIRATION = ON,
             DEFAULT_DATABASE = [master];
END
GO

GRANT CONNECT SQL TO [SqlSecAssess];
GRANT VIEW SERVER STATE TO [SqlSecAssess];
GRANT VIEW ANY DEFINITION TO [SqlSecAssess];
GRANT VIEW ANY DATABASE TO [SqlSecAssess];
-- SQL Server 2022+ split permissions (ignore errors on older versions):
-- GRANT VIEW SERVER PERFORMANCE STATE TO [SqlSecAssess];
-- GRANT VIEW SERVER SECURITY STATE TO [SqlSecAssess];
-- Optional (only if Extended Events / trace deep inspection is required):
-- GRANT ALTER TRACE TO [SqlSecAssess];
-- NOTE: Force Encryption / HideInstance via xp_instance_regread often requires
-- sysadmin (or equivalent). Least-privilege runs may report those checks as NA
-- and still use CurrentSessionEncryptOption from dm_exec_connections.
GO

-- Allow reading SQL Agent job metadata + backup history
USE [msdb];
GO
IF NOT EXISTS (SELECT 1 FROM sys.database_principals WHERE name = N'SqlSecAssess')
BEGIN
    CREATE USER [SqlSecAssess] FOR LOGIN [SqlSecAssess];
END
GO
ALTER ROLE [db_datareader] ADD MEMBER [SqlSecAssess];
IF EXISTS (SELECT 1 FROM sys.database_principals WHERE name = N'SQLAgentReaderRole' AND type = 'R')
    ALTER ROLE [SQLAgentReaderRole] ADD MEMBER [SqlSecAssess];
GO

-- REQUIRED for per-database collectors (guest/orphans/roles/public/AE/RLS):
-- Create a user + CONNECT in every ONLINE user database.
-- Without this you get: "SqlSecAssess is not able to access the database ... under the current security context."
USE [master];
GO
DECLARE @db sysname;
DECLARE @sql nvarchar(max);
DECLARE db_cursor CURSOR LOCAL FAST_FORWARD FOR
    SELECT name
    FROM sys.databases
    WHERE database_id > 4
      AND state_desc = N'ONLINE'
      AND ISNULL(is_read_only, 0) = 0
      AND HAS_DBACCESS(name) = 1;

OPEN db_cursor;
FETCH NEXT FROM db_cursor INTO @db;
WHILE @@FETCH_STATUS = 0
BEGIN
    SET @sql = N'
USE ' + QUOTENAME(@db) + N';
IF NOT EXISTS (SELECT 1 FROM sys.database_principals WHERE name = N''SqlSecAssess'')
    CREATE USER [SqlSecAssess] FOR LOGIN [SqlSecAssess];
ALTER ROLE [db_datareader] ADD MEMBER [SqlSecAssess];
';
    BEGIN TRY
        EXEC sys.sp_executesql @sql;
        PRINT N'Granted SqlSecAssess in ' + @db;
    END TRY
    BEGIN CATCH
        PRINT N'SKIP ' + @db + N': ' + ERROR_MESSAGE();
    END CATCH;

    FETCH NEXT FROM db_cursor INTO @db;
END
CLOSE db_cursor;
DEALLOCATE db_cursor;
GO

USE [master];
GO
