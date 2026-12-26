-- 建立 Mini-SSO 專用的資料庫帳號（docker-compose 的 db-init 服務每次啟動都會跑
-- 一次，所以每一段都要能重複執行）。
--
-- 為什麼不直接用 sa：sa 是整台 SQL Server 的最高權限，應用程式用它連線的話，
-- 程式裡任何一個可以被利用的洞，拿到的就是「整台資料庫伺服器」而不只是 Auth
-- 這個資料庫。這個帳號只在 Auth 資料庫裡有權限；給到 db_owner 是因為服務啟動
-- 時要自己跑 EF Core migration（建表、改表）。
--
-- $(APP_PASSWORD) 由 sqlcmd 的 -v 參數帶入（來源是 .env 的 DB_APP_PASSWORD）。

IF DB_ID(N'Auth') IS NULL
    CREATE DATABASE [Auth];
GO

IF NOT EXISTS (SELECT 1 FROM sys.server_principals WHERE name = N'mini_sso_app')
    CREATE LOGIN [mini_sso_app] WITH PASSWORD = N'$(APP_PASSWORD)';
ELSE
    ALTER LOGIN [mini_sso_app] WITH PASSWORD = N'$(APP_PASSWORD)';
GO

USE [Auth];
GO

IF NOT EXISTS (SELECT 1 FROM sys.database_principals WHERE name = N'mini_sso_app')
    CREATE USER [mini_sso_app] FOR LOGIN [mini_sso_app];
GO

ALTER ROLE [db_owner] ADD MEMBER [mini_sso_app];
GO
