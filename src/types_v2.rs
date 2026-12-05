// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use serde::{Deserialize, Serialize};

#[derive(Debug, Deserialize, PartialEq, Serialize)]
pub enum RotType {
    Helios,
    Oxide,
    Instance,
}

#[derive(Debug, Deserialize, PartialEq, Serialize)]
pub struct Attestation {
    pub rot: RotType,
    #[serde(with = "hex")]
    pub data: Vec<u8>,
}

#[derive(Debug, Deserialize, PartialEq, Serialize)]
pub struct CertChain {
    pub rot: RotType,
    pub data: Vec<String>,
}

#[allow(dead_code)]
#[derive(Debug, Deserialize, Serialize)]
pub struct MeasurementLog {
    pub rot: RotType,
    #[serde(with = "hex")]
    pub data: Vec<u8>,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct VmInstanceAttestation {
    // attestation / signature from the:
    // - Oxide Platform RoT: ed25519
    // - Helios RoT: p384
    pub attestations: Vec<Attestation>,

    pub cert_chains: Vec<CertChain>,

    // measurement logs from the:
    // - Oxide Platform RoT: a hubpack serialized attest_data::Log
    // - VM Instance RoT: a JSON serialized VmInstanceConf structure
    pub measurement_logs: Vec<MeasurementLog>,
}
