use rocket::http::Status;
use rocket::response::status;
use rocket::serde::json::Json;
use rocket::{get, post};

use crate::config::jwt::secret;
use crate::errors::users::{LoginResponseError, RegisterResponseError};
use crate::models::user::{NewUser, User};
use crate::request_guards::auth::JwtGuard;
use crate::schema::users;

use bcrypt::{hash, verify, DEFAULT_COST};
use diesel::prelude::*;
use rocket_sync_db_pools::database;

use chrono::{Duration, Utc};
use jsonwebtoken::{encode, EncodingKey, Header};
use serde::{Deserialize, Serialize};
use validator::Validate;
use validator::ValidateEmail;

#[derive(Debug, Serialize, Deserialize)]
pub struct Claims {
    pub sub: String, // Subject (e.g., user ID or email)
    exp: usize,      // Expiration time
}

#[derive(Validate, Deserialize)]
pub struct LoginData {
    #[validate(length(min = 1))]
    pub username_or_email: String,
    #[validate(length(min = 6, message = "Password must be at least 6 characters"))]
    pub password: String,
}

#[derive(Validate, Deserialize)]
pub struct RegisterData {
    #[validate(length(min = 1, message = "Username cannot be empty"))]
    pub username: String,
    #[validate(email(message = "Invalid email format"))]
    pub email: String,
    #[validate(length(min = 6, message = "Password must be at least 6 characters"))]
    pub password: String,
    #[validate(must_match(other = "password", message = "Passwords do not match"))]
    pub password_confirm: String,
}

#[database("postgres_db")]
pub struct DbConn(diesel::PgConnection);

#[post("/login", format = "application/json", data = "<user>")]
pub async fn login(
    conn: DbConn,
    user: Json<LoginData>,
) -> Result<status::Accepted<String>, LoginResponseError> {
    user.validate()?;
    let username_or_email = user.username_or_email.clone();

    let password = user.password.clone();

    conn.run(move |c| {
        let user = users::table
            .filter(users::username.eq(&username_or_email).or(users::email.eq(
                match ValidateEmail::validate_email(&username_or_email) {
                    true => &username_or_email,
                    _ => "",
                },
            )))
            .first::<User>(c)?;

        if verify(&password, &user.password)? {
            let expiration = Utc::now()
                .checked_add_signed(Duration::hours(24)) // Token expires in 24 hours
                .expect("Invalid timestamp")
                .timestamp() as usize;

            let claims = Claims {
                sub: user.email.clone(), // Store user email in the token
                exp: expiration,
            };

            let token = encode(
                &Header::default(),
                &claims,
                &EncodingKey::from_secret(secret()?.as_bytes()),
            )?;

            Ok(status::Accepted(format!("token: {}", token)))
        } else {
            Err(LoginResponseError::WrongLoginData)
        }
    })
    .await
}

#[post("/register", format = "application/json", data = "<user>")]
pub async fn register(
    conn: DbConn,
    user: Json<RegisterData>,
) -> Result<Status, RegisterResponseError> {
    let user = user.into_inner();

    user.validate()?;

    let hashed_password = hash(&user.password, DEFAULT_COST)?;

    let new_user = NewUser {
        username: user.username.clone(),
        email: user.email.clone(),
        password: hashed_password
    };

    conn.run(move |c| {
        diesel::insert_into(users::table)
            .values(&new_user)
            .execute(c)?;
        Ok(Status::Created)
    })
    .await
}

// Can access with JWT
#[get("/protected")]
pub fn protected(jwt: JwtGuard) -> String {
    format!("Welcome, {}! This is a protected endpoint.", jwt.email)
}
