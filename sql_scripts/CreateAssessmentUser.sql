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

-- Allow reading SQL Agent job metadata
USE [msdb];
GO
IF NOT EXISTS (SELECT 1 FROM sys.database_principals WHERE name = N'SqlSecAssess')
BEGIN
    CREATE USER [SqlSecAssess] FOR LOGIN [SqlSecAssess];
END
GO
ALTER ROLE [db_datareader] ADD MEMBER [SqlSecAssess];
-- SQLAgentReaderRole helps enumerate jobs without owning them
IF EXISTS (SELECT 1 FROM sys.database_principals WHERE name = N'SQLAgentReaderRole' AND type = 'R')
    ALTER ROLE [SQLAgentReaderRole] ADD MEMBER [SqlSecAssess];
GO

-- Optional: create a user in each user database for orphaned-user / role crawls.
-- Uncomment and adjust as needed, or grant CONNECT via a scripted loop.
/*
USE [YourUserDatabase];
CREATE USER [SqlSecAssess] FOR LOGIN [SqlSecAssess];
ALTER ROLE [db_datareader] ADD MEMBER [SqlSecAssess];
-- or: GRANT VIEW DEFINITION TO [SqlSecAssess];
*/

USE [master];
GO
