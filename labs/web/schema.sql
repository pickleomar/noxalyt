CREATE TABLE IF NOT EXISTS schema_version (version integer PRIMARY KEY);

CREATE TABLE IF NOT EXISTS settings (
    id integer PRIMARY KEY CHECK (id = 1),
    flask_secret text NOT NULL,
    jwt_kid text NOT NULL,
    jwt_private_pem text NOT NULL,
    jwt_public_pem text NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
    id serial PRIMARY KEY,
    username text UNIQUE NOT NULL,
    password_hash text NOT NULL,
    role text NOT NULL CHECK (role IN ('team', 'support', 'admin')),
    email text
);

CREATE TABLE IF NOT EXISTS sessions (
    sid_hash text PRIMARY KEY,
    user_id integer REFERENCES users(id) ON DELETE CASCADE,
    csrf text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    last_seen timestamptz NOT NULL DEFAULT clock_timestamp(),
    initial_ua_hash text,
    last_ua_hash text
);

CREATE TABLE IF NOT EXISTS products (
    id integer PRIMARY KEY,
    name text NOT NULL,
    description text NOT NULL,
    price_cents integer NOT NULL CHECK (price_cents >= 0)
);

CREATE TABLE IF NOT EXISTS orders (
    id integer PRIMARY KEY,
    user_id integer NOT NULL REFERENCES users(id),
    status text NOT NULL,
    delivery_note text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE IF NOT EXISTS order_items (
    order_id integer REFERENCES orders(id) ON DELETE CASCADE,
    product_id integer REFERENCES products(id),
    quantity integer NOT NULL CHECK (quantity > 0),
    PRIMARY KEY (order_id, product_id)
);

CREATE TABLE IF NOT EXISTS secrets (
    name text PRIMARY KEY,
    value text NOT NULL
);

CREATE TABLE IF NOT EXISTS reviews (
    id serial PRIMARY KEY,
    product_id integer NOT NULL REFERENCES products(id),
    author text NOT NULL,
    body text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE IF NOT EXISTS xss_leaks (
    id serial PRIMARY KEY,
    data text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE IF NOT EXISTS challenges (
    id serial PRIMARY KEY,
    slug text UNIQUE NOT NULL,
    title text NOT NULL,
    category text NOT NULL,
    description text NOT NULL,
    hint text,
    points integer NOT NULL CHECK (points > 0),
    flag_hash text NOT NULL
);

CREATE TABLE IF NOT EXISTS solves (
    team_id integer REFERENCES users(id),
    challenge_id integer REFERENCES challenges(id),
    solved_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (team_id, challenge_id)
);

CREATE TABLE IF NOT EXISTS password_resets (
    token_hash text PRIMARY KEY,
    user_id integer NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_at timestamptz NOT NULL,
    used_at timestamptz
);

CREATE TABLE IF NOT EXISTS grants (
    id serial PRIMARY KEY,
    team_id integer NOT NULL REFERENCES users(id),
    granted_by integer NOT NULL REFERENCES users(id),
    granted_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
