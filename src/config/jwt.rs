use std::env;
use thiserror::Error;

#[derive(Error, Debug)]
pub enum SecretError {
    #[error("failed to load environment variables")]
    EnvError(#[from] dotenvy::Error),
    #[error("environment variable `JWT_SECRET` not found")]
    EnvVarError(#[from] env::VarError),
}

pub fn secret() -> Result<String, SecretError> {
    dotenvy::dotenv()?;

    Ok(env::var("JWT_SECRET")?)
}
