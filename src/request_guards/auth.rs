use crate::config::jwt::secret;
use crate::routes::users::Claims;
use jsonwebtoken::{decode, DecodingKey, Validation};
use rocket::http::Status;
use rocket::request::{FromRequest, Outcome, Request};

pub struct JwtGuard {
    pub email: String, // Extracted email from the JWT
}

#[rocket::async_trait]
impl<'r> FromRequest<'r> for JwtGuard {
    type Error = String;

    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        // Extract the token from the Authorization header
        let auth_header = request.headers().get_one("Authorization");
        if auth_header.is_none() {
            return Outcome::Error((Status::Unauthorized, "Missing token".to_string()));
        }

        let token = auth_header.unwrap().replace("Bearer ", "");

        // Decode and verify the token
        match decode::<Claims>(
            &token,
            &DecodingKey::from_secret(secret().unwrap().as_ref()),
            &Validation::default(),
        ) {
            Ok(token_data) => {
                let email = token_data.claims.sub;
                Outcome::Success(JwtGuard { email })
            }
            Err(_) => Outcome::Error((Status::Unauthorized, "Invalid token".to_string())),
        }
    }
}
