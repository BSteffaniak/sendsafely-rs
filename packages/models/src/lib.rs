#![cfg_attr(feature = "fail-on-warnings", deny(warnings))]
#![warn(clippy::all, clippy::pedantic, clippy::nursery, clippy::cargo)]
#![allow(clippy::multiple_crate_versions)]
#![forbid(unsafe_code)]

//! Wire models for the SendSafely REST API.
//!
//! These types describe what the server returns. They are deliberately
//! lenient: every field defaults when absent, numeric fields accept numbers
//! or numeric strings, and every enum has an `Unknown` fallback so a new
//! server value never breaks deserialization. Date fields are kept as the raw
//! strings the server sends.
//!
//! This crate performs no I/O and holds no secrets. Secret-bearing values
//! (keycodes, server secrets) live in `sendsafely_crypto`.

mod contact;
mod de;
mod directory;
mod enterprise;
mod file;
mod ids;
mod keys;
mod package;
mod recipient;
mod response;
mod state;
mod user;

pub use contact::{ContactGroup, ContactGroupMember};
pub use directory::{Directory, DirectorySummary};
pub use enterprise::EnterpriseInfo;
pub use file::{FileDetails, FileInfo, FileVersion};
pub use ids::{
    ContactGroupId, DirectoryId, DropzoneId, FileId, PackageCode, PackageId, PublicKeyId,
    RecipientId, UserId,
};
pub use keys::PublicKeyInfo;
pub use package::{
    ActivityLogEntry, Package, PackageList, PackageSummary, Pagination, RecipientHistoryEntry,
    ServerSecret,
};
pub use recipient::{Confirmation, CountryCode, PhoneNumber, Recipient};
pub use response::ApiResponse;
pub use state::{PackageState, PackageStatusFilter};
pub use user::UserInfo;
