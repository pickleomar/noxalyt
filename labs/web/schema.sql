CREATE TABLE IF NOT EXISTS settings (id integer PRIMARY KEY CHECK(id=1), secret text NOT NULL);
CREATE TABLE IF NOT EXISTS users (id serial PRIMARY KEY, username text UNIQUE NOT NULL, password_hash text NOT NULL, role text NOT NULL CHECK(role IN ('team','author','organizer')));
CREATE TABLE IF NOT EXISTS challenges (id integer PRIMARY KEY, title text NOT NULL, description text NOT NULL, flag_hash text NOT NULL, points integer NOT NULL CHECK(points>0));
CREATE TABLE IF NOT EXISTS hints (id integer PRIMARY KEY, challenge_id integer UNIQUE REFERENCES challenges(id), body text NOT NULL, scheduled_at timestamptz, published_at timestamptz, published_by integer REFERENCES users(id), CHECK ((published_at IS NULL) = (published_by IS NULL)));
CREATE TABLE IF NOT EXISTS solves (team_id integer REFERENCES users(id), challenge_id integer REFERENCES challenges(id), solved_at timestamptz NOT NULL DEFAULT clock_timestamp(), PRIMARY KEY(team_id,challenge_id));
CREATE TABLE IF NOT EXISTS publications (hint_id integer PRIMARY KEY REFERENCES hints(id), actor_id integer NOT NULL REFERENCES users(id), published_at timestamptz NOT NULL, request_id text NOT NULL);
