CREATE TABLE IF NOT EXISTS users (
  id BIGSERIAL PRIMARY KEY,
  user_id VARCHAR(40) UNIQUE NOT NULL,
  password_hash TEXT NOT NULL,
  name VARCHAR(120) NOT NULL,
  mobile VARCHAR(20) NOT NULL,
  location TEXT,
  role VARCHAR(20) NOT NULL CHECK (role IN ('admin','customer','hospital','shop','delivery')),
  status VARCHAR(20) NOT NULL DEFAULT 'active' CHECK (status IN ('pending','active','blocked')),
  hospital_name VARCHAR(160),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS medicines (
  id BIGSERIAL PRIMARY KEY,
  brand_name VARCHAR(180) NOT NULL,
  generic_name VARCHAR(180) NOT NULL,
  composition TEXT NOT NULL,
  strength VARCHAR(80) NOT NULL,
  form VARCHAR(60) NOT NULL,
  manufacturer VARCHAR(160),
  uses TEXT,
  price NUMERIC(10,2),
  stock INTEGER NOT NULL DEFAULT 0 CHECK (stock >= 0),
  verified BOOLEAN NOT NULL DEFAULT FALSE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS medicines_search_idx ON medicines USING GIN (to_tsvector('simple', coalesce(brand_name,'') || ' ' || coalesce(generic_name,'') || ' ' || coalesce(composition,'')));
CREATE TABLE IF NOT EXISTS orders (
  id BIGSERIAL PRIMARY KEY,
  order_code VARCHAR(40) UNIQUE NOT NULL,
  customer_id BIGINT REFERENCES users(id),
  hospital_id BIGINT REFERENCES users(id),
  medicine_id BIGINT REFERENCES medicines(id),
  medicine_text VARCHAR(220) NOT NULL,
  quantity INTEGER NOT NULL CHECK (quantity > 0),
  notes TEXT,
  status VARCHAR(30) NOT NULL DEFAULT 'Received',
  delivery_id BIGINT REFERENCES users(id),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
