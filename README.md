## Run Postgresql container

```bash
chmod +x scripts/init-db.sh
./scripts/init-db.sh
```

## Use diesel (Install if you haven't installed it before)

```bash
cargo install diesel_cli
diesel setup
diesel migration generate create_users
diesel migration run
```

## Rocket-rs, Diesel and Postgres SQL

```bash
cargo watch -x run
```


