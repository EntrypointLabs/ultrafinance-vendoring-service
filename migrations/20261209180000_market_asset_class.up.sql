-- =============================================================================
-- Market asset class (007)
-- The kind of asset a catalog market tracks, as the venue names it (for example
-- equities for Phoenix stock perps), so the console can sort markets by class.
-- =============================================================================

alter table market add column asset_class text check (length(asset_class) <= 32);
comment on column market.asset_class is 'The venue''s own lowercase name for the kind of asset, such as crypto, equities or commodities (routing''s extra.assetClass). Null when the venue names none; the catalog sync sets it when routing sends one.';
