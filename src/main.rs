#[macro_use]
extern crate rocket;
use chat_e2e_rs::routes::{
    health_check::health_check, home::index, users::login, users::protected, users::register,
    users::DbConn
};

#[launch]
fn rocket() -> _ {
    rocket::build().attach(DbConn::fairing())
    .mount(
        "/",
        routes![index, health_check, login, register, protected],
    )
}
