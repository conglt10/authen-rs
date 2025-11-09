use crate::config::jwt::SecretError;
use bcrypt::BcryptError;
use diesel::result::Error as DieselError;
use jsonwebtoken::errors::Error as JWTError;
use ring::error::Unspecified;
use rocket::http::Status;
use rocket::request::Request;
use rocket::response::{self, status, Responder};
use rocket::serde::json::{json, Json};
use thiserror::Error;
use validator::ValidationErrors;
use validator::ValidationErrorsKind::Field;

#[derive(Error, Debug)]
pub enum LoginResponseError {
    #[error("request data invalid")]
    InvalidBody(#[from] ValidationErrors),
    #[error("query result error")]
    QueryFailed(#[from] DieselError),
    #[error("verify password error")]
    VerifyFailed(#[from] BcryptError),
    #[error("get jwt in env secret erro")]
    GetJWTFailed(#[from] SecretError),
    #[error("jwt check error")]
    JWTFailed(#[from] JWTError),
    #[error("username or password wrong")]
    WrongLoginData,
}

#[derive(Error, Debug)]
pub enum RegisterResponseError {
    #[error("request data invalid")]
    InvalidBody(#[from] ValidationErrors),
    #[error("inser user to db error")]
    InsertFailed(#[from] DieselError),
    #[error("verify password error")]
    HashPasswordFailed(#[from] BcryptError),
    #[error("Create ECDH keys")]
    GenKeyFailed(#[from] Unspecified),
}

impl<'r> Responder<'r, 'static> for LoginResponseError {
    fn respond_to(self, req: &'r Request<'_>) -> response::Result<'static> {
        match self {
            LoginResponseError::InvalidBody(_) => status::Custom(
                Status::BadRequest,
                Json(json!({ "error": "Username/Email or Password invalid" })),
            )
            .respond_to(req),
            LoginResponseError::QueryFailed(error) => match error {
                DieselError::NotFound => {
                    status::Custom(Status::NotFound, Json(json!({ "error": "User not found" })))
                        .respond_to(req)
                }
                _ => status::Custom(
                    Status::InternalServerError,
                    Json(json!({ "error": "Database query failed" })),
                )
                .respond_to(req),
            },
            LoginResponseError::VerifyFailed(_) => status::Custom(
                Status::Unauthorized,
                Json(json!({ "error": "Username/Email or Password failed" })),
            )
            .respond_to(req),
            LoginResponseError::GetJWTFailed(_) => status::Custom(
                Status::InternalServerError,
                Json(json!({ "error": "JWT verify failed" })),
            )
            .respond_to(req),
            LoginResponseError::JWTFailed(_) => status::Custom(
                Status::Unauthorized,
                Json(json!({ "error": "JWT validation failed" })),
            )
            .respond_to(req),
            LoginResponseError::WrongLoginData => status::Custom(
                Status::Unauthorized,
                Json(json!({ "error": "Username/Email or Password wrong" })),
            )
            .respond_to(req),
        }
    }
}

impl<'r> Responder<'r, 'static> for RegisterResponseError {
    fn respond_to(self, req: &'r Request<'_>) -> response::Result<'static> {
        match self {
            RegisterResponseError::InvalidBody(err) => {
                let mut errors = json!({});

                for (field, field_errors) in err.into_errors() {
                    if let Field(field_errors) = field_errors {
                        errors[field] = field_errors
                            .into_iter()
                            .map(|field_error| field_error.code)
                            .collect();
                    }
                }

                status::Custom(Status::BadRequest, Json(json!({ "error": errors }))).respond_to(req)
            }
            RegisterResponseError::InsertFailed(_) => status::Custom(
                Status::InternalServerError,
                Json(json!({ "error": "Insert user failed" })),
            )
            .respond_to(req),
            RegisterResponseError::HashPasswordFailed(_)
            | RegisterResponseError::GenKeyFailed(_) => status::Custom(
                Status::InternalServerError,
                Json(json!({ "error": "Internal Server Error" })),
            )
            .respond_to(req),
        }
    }
}
