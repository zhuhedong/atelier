use std::process::ExitCode;

fn main() -> ExitCode {
    drv_common::run_main(drv_postgres::PostgresDriver::new)
}
