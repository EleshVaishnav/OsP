-- Visra v1.0.0 (Layer 3): Allow 's3' source kind in visra_data_sources.

ALTER TABLE visra_data_sources
    DROP CONSTRAINT IF EXISTS visra_data_sources_kind_check;

ALTER TABLE visra_data_sources
    ADD CONSTRAINT visra_data_sources_kind_check
    CHECK (kind IN ('csv', 'rest_json', 'postgres', 's3'));
