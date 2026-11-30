CREATE TABLE IF NOT EXISTS lab_demo (id integer PRIMARY KEY, message text NOT NULL);
INSERT INTO lab_demo VALUES (1, 'Lab06 audit fixture') ON CONFLICT (id) DO NOTHING;
