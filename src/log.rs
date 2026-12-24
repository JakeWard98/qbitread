//! Log lines go to stderr as "LEVEL: message". Write errors are ignored: a
//! closed log pipe must not take the server down (eprintln! would panic).

use std::io::Write;

pub fn write(level: &str, args: std::fmt::Arguments) {
    let _ = std::io::stderr()
        .lock()
        .write_all(format!("{level}: {args}\n").as_bytes());
}

macro_rules! info { ($($a:tt)*) => { $crate::log::write("INFO", format_args!($($a)*)) } }
macro_rules! warning { ($($a:tt)*) => { $crate::log::write("WARNING", format_args!($($a)*)) } }
macro_rules! error { ($($a:tt)*) => { $crate::log::write("ERROR", format_args!($($a)*)) } }
pub(crate) use {error, info, warning};
