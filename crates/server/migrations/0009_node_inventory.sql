ALTER TABLE node_control ADD COLUMN allow_inventory INTEGER NOT NULL DEFAULT 0 CHECK(allow_inventory IN (0,1));
ALTER TABLE node_control ADD COLUMN inventory_received_at INTEGER CHECK(inventory_received_at IS NULL OR inventory_received_at>=issued_at);
ALTER TABLE node_control ADD COLUMN inventory TEXT CHECK(inventory IS NULL OR length(inventory)<=49152);
