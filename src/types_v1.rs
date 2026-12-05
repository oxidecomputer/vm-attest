// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use serde::{Deserialize, Serialize};

#[derive(Debug, Deserialize, PartialEq, Serialize)]
pub enum RotType {
    OxidePlatform,
    OxideInstance,
}

#[allow(dead_code)]
#[derive(Debug, Deserialize, Serialize)]
pub struct MeasurementLog {
    pub rot: RotType,
    pub data: Vec<u8>,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct VmInstanceAttestation {
    // the attestation from the Oxide Platform RoT
    // the message signed by RoT is:
    //   attestation = sign(hubpack(log) | qualifying_data)
    // where:
    //   `vm_data` is the 32 bytres passed from the VM down to the VmInstanceRot
    //   `qualifying_data` = sha(vm_cfg | vm_data)
    // this is a hubpack serialization of the `attest_data::Attestation`
    // structure
    // NOTE: JSON would be better
    pub attestation: Vec<u8>,

    // the platform RoT cert chain
    // these are DER encoded, ordered from leaf to first intermediate
    // TODO: encoding these as PEM strings may be preferable, the JSON encoded
    // `Vec<u8>` may end up being less efficient
    pub cert_chain: Vec<Vec<u8>>,

    // measurement logs from the:
    // - Oxide Platform RoT: a hubpack serialized attest_data::Log
    // - VM Instance RoT: a JSON serialized mock::Measurement structure
    pub measurement_logs: Vec<MeasurementLog>,
}
