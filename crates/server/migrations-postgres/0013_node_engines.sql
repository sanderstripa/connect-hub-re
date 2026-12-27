ALTER TABLE node_control DROP CONSTRAINT node_control_engine_check;
ALTER TABLE node_control ADD CHECK(engine IN ('xray','private-tunnel','sudoku','mtproto'));
