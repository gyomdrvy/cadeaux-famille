-- Appliquer dans le SQL Editor après schema.sql. Les politiques RLS restent actives.
GRANT USAGE ON SCHEMA public TO authenticated;
GRANT SELECT ON public.households TO authenticated;
GRANT SELECT ON public.members TO authenticated;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.records TO authenticated;
