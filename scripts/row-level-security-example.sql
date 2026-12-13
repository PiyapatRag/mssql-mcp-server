/*
  Row-Level Security driven by the MCP server's session context
  ==============================================================

  The server can set SQL Server session context on every connection it uses,
  from the connection's or role's "sessionContext" setting:

    "sessionContext": { "tenant_id": 42 }                    -- fixed value
    "sessionContext": { "tenant_id": "${claim:tid}" }        -- per caller (HTTP + JWT)

  The values are set with sys.sp_set_session_context at the start of every
  batch the server sends, and callers' SQL may not call sp_set_session_context
  itself while a session context is configured. A native RLS security policy then filters
  rows in the engine. Unlike text-based filtering, this cannot be bypassed by
  how the query is written: views, joins, CTEs and subqueries all see only the
  allowed rows.

  Adapt the schema, table and column names below to your database.
  Run as a user with ALTER ANY SECURITY POLICY (for example db_owner).
*/

-- 1. A schema to hold the security objects, kept apart from application objects.
IF SCHEMA_ID(N'security') IS NULL EXEC (N'CREATE SCHEMA security AUTHORIZATION dbo');
GO

-- 2. Predicate function: a row is visible when its TenantId matches the
--    session context value. The cast keeps NULL (no session context) from
--    matching anything, so a connection without session context sees no rows.
CREATE OR ALTER FUNCTION security.fn_tenant_predicate (@TenantId int)
RETURNS TABLE
WITH SCHEMABINDING
AS
RETURN
  SELECT 1 AS allowed
  WHERE @TenantId = CAST(SESSION_CONTEXT(N'tenant_id') AS int);
GO

-- 3. The policy: a FILTER predicate hides other tenants' rows from reads;
--    BLOCK predicates stop writes that would create or move rows into another
--    tenant (relevant only on connections that allow writes).
IF EXISTS (SELECT 1 FROM sys.security_policies WHERE name = N'TenantPolicy' AND SCHEMA_NAME(schema_id) = N'security')
  DROP SECURITY POLICY security.TenantPolicy;
GO
CREATE SECURITY POLICY security.TenantPolicy
  ADD FILTER PREDICATE security.fn_tenant_predicate(TenantId) ON hr.Employees,
  ADD BLOCK PREDICATE security.fn_tenant_predicate(TenantId) ON hr.Employees AFTER INSERT,
  ADD BLOCK PREDICATE security.fn_tenant_predicate(TenantId) ON hr.Employees AFTER UPDATE
  WITH (STATE = ON);
GO

-- 4. Check it:
--    EXEC sys.sp_set_session_context @key = N'tenant_id', @value = 1;
--    SELECT * FROM hr.Employees;   -- only TenantId = 1
--
-- Notes
--  * Members of db_owner and sysadmin are filtered too. To exempt an admin
--    login, add  OR IS_MEMBER(N'db_owner') = 1  to the predicate (and make
--    sure the MCP server's login is NOT a member).
--  * Give the MCP login only SELECT (and EXECUTE on allow-listed procedures),
--    never ALTER ANY SECURITY POLICY, so it cannot switch the policy off.
--  * To remove:  DROP SECURITY POLICY security.TenantPolicy;
--                DROP FUNCTION security.fn_tenant_predicate;
