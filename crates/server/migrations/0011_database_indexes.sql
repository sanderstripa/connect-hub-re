-- Stable ordering and administrator/session maintenance without scans.
CREATE INDEX connections_created_id ON connections(created_at, id);
CREATE INDEX clients_connection_created_id ON clients(connection_id, created_at, id);
CREATE INDEX sessions_administrator ON sessions(administrator_id);
