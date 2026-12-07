-- Empty accepts the default ID token algorithms; otherwise the only one accepted.
ALTER TABLE resource_registry ADD COLUMN self_service_id_token_signed_response_alg TEXT NOT NULL DEFAULT '';
