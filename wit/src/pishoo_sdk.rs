//! Guest bindings and helpers for components running on a Pishoo host.

mod bindings {
    wit_bindgen::generate!({
        path: ".",
        world: "guest",
        with: {
            "wasi:io/error@0.2.12": wasip2::io::error,
            "wasi:io/poll@0.2.12": wasip2::io::poll,
            "wasi:io/streams@0.2.12": wasip2::io::streams,
        },
        additional_derives: [PartialEq, Eq],
        additional_derives_ignore: [
            "value",
            "row",
        ],
        generate_all,
    });
}

pub mod db;
pub mod file_http;
pub mod http;
pub use bindings::pishoo::host::{fs, signatures};
pub use http::{query, response, router};

/// Invocation facts verified by the host.
pub mod identity {
    pub use super::bindings::pishoo::host::identity::*;

    impl Context {
        pub fn is_owner(&self) -> bool {
            matches!(&self.caller, Caller::Direct(actor) if actor == &self.local)
        }

        pub fn is_owner_or_delegated(&self) -> bool {
            self.is_owner() || matches!(self.caller, Caller::Delegated(_))
        }

        pub fn effective_actor(&self) -> Option<&Principal> {
            match &self.caller {
                Caller::Direct(actor) => Some(actor),
                Caller::Delegated(_) => Some(&self.local),
                Caller::Anonymous | Caller::LocalService(_) => None,
            }
        }

        pub fn direct_caller(&self) -> Option<&Principal> {
            match &self.caller {
                Caller::Direct(actor) => Some(actor),
                _ => None,
            }
        }

        #[deprecated(
            note = "use effective_actor to include delegations or direct_caller for direct calls"
        )]
        pub fn direct_actor(&self) -> Option<&Principal> {
            self.effective_actor()
        }

        pub fn service_package(&self) -> Option<&str> {
            match &self.caller {
                Caller::LocalService(service) => Some(&service.package),
                _ => None,
            }
        }

        pub fn is_service(&self, package: &str) -> bool {
            self.service_package() == Some(package)
        }
    }
}
