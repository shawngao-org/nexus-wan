#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    nexuswan_client_lib_entry();
}

fn nexuswan_client_lib_entry() {
    nexuswan_client::run();
}
