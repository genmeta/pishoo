-- Import the 0.9.2 split ACL database into the v5 identity schema.
-- Only the catalog read moved. Its former PUT and DELETE operations were retired.
-- Keep the modern rule if a selector already occupies the same policy slot.
UPDATE access_rule AS released
SET api = '/std/acl/permission/list'
WHERE api = '/std/acl/permissions'
  AND method IN ('GET', 'HEAD', '*')
  AND NOT EXISTS (
      SELECT 1 FROM access_rule AS current
      WHERE current.api = '/std/acl/permission/list'
        AND current.method = released.method
        AND (
            current.grantee = released.grantee
            OR (current.grantee = '*?' AND released.grantee IN ('**', '?'))
            OR (released.grantee = '*?' AND current.grantee IN ('**', '?'))
        )
  );

-- Preserve review IDs, subject bindings, decisions, and expiry.
UPDATE access_review AS released
SET api = '/std/acl/permission/list'
WHERE api = '/std/acl/permissions'
  AND method IN ('GET', 'HEAD')
  AND (
      released.stage <> 'pending'
      OR NOT EXISTS (
          SELECT 1 FROM access_review AS current
          WHERE current.api = '/std/acl/permission/list'
            AND current.stage = 'pending'
            AND current.method = released.method
            AND current.visitor = released.visitor
            AND current.visitor_sid = released.visitor_sid
      )
  );
