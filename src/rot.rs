// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use attest_data::AttestDataError as OxAttestDataError;
use helios_rot::{DynHeliosRot, HeliosRot};
use hubpack::SerializedSize;
use oxide_rot::{Attestation as OxAttestation, Log, OxideRot, OxideRotError};
use sha2::{Digest, Sha256};
use x509_cert::der::Encode;

use crate::{
    QualifyingData, VmInstanceAttester, VmInstanceConf, types_v1, types_v2,
};

/// Errors returned when trying to sign an attestation
#[derive(Debug, thiserror::Error)]
pub enum VmInstanceRotError {
    #[error("error encoding cert as DER")]
    DerEncodeError(#[from] x509_cert::der::Error),
    #[error("error deserializing data")]
    Serialize,
    #[error("error from Oxide attestation interface")]
    OxideAttestError(#[from] OxideRotError),
    #[error("error from Oxide attestation data")]
    OxideAttestDataError(#[from] OxAttestDataError),
    #[error("Rot has no cert chain")]
    NoCertChain,
    #[error("error converting instance log")]
    VmInstanceMocData(#[from] serde_json::Error),
}

/// This type represents the `propolis` process that backs a VM. This type has
/// an interface similar to the `vm_attest::VmInstanceAttester` but we require
pub struct VmInstanceRot {
    helios_rot: Box<dyn DynHeliosRot>,
    oxide_rot: Box<dyn OxideRot + Send + Sync>,
}

impl VmInstanceRot {
    /// Create an instance of the `VmInstanceRot` type. A `Box`ed type
    /// implementing the oxide_rot::Attest is provided to the constructor.
    /// This type connects the `VmInstanceRot` to the oxide platform rot, or
    /// possibly a mock implementation thereof.
    pub fn new(
        helios_rot: Box<dyn DynHeliosRot>,
        oxide_rot: Box<dyn OxideRot + Send + Sync>,
    ) -> Self {
        Self {
            helios_rot,
            oxide_rot,
        }
    }
}

#[async_trait::async_trait]
impl VmInstanceAttester for VmInstanceRot {
    type Error = VmInstanceRotError;
    /// Acting as the VmInstanceRot `propolis` receives:
    /// - qualifying data from the caller
    /// - a `VmInstanceConf` structure describing the Vm being executed
    ///
    /// It then combines this data using a `Sha256` digest and provides the
    /// output to the oxide platform Rot as qualifying data. The resultant
    /// attestation from the platform rot is then combined with all data
    /// required to verify it in a `VmInstanceAttestation` and returned to the
    /// caller.
    async fn attest(
        &self,
        instance_conf: &VmInstanceConf,
        qualifying_data: &QualifyingData,
    ) -> Result<types_v1::VmInstanceAttestation, Self::Error> {
        use types_v1::{MeasurementLog, RotType};

        let instance_conf =
            serde_json::to_string(instance_conf)?.as_bytes().to_vec();

        // Roll the VM config data (UUID & rootfs digest) into a digest with
        // the qualifying data provided by the VM instance.
        let mut msg = Sha256::new();
        msg.update(&instance_conf);
        msg.update(qualifying_data);

        // smuggle the updated qualifying data through the `Nonce`
        // type down to the Oxide Platform RoT
        let qdata = oxide_rot::QualifyingData::Q32(attest_data::Array(
            msg.finalize().into(),
        ));
        let attest = self.oxide_rot.attest(&qdata).await?;

        // serialize the attestation back to hubpack
        // TODO: this should be a JSON encoding
        let mut attestation = vec![0u8; OxAttestation::MAX_SIZE];
        let len = hubpack::serialize(&mut attestation, &attest)
            .map_err(|_| VmInstanceRotError::Serialize)?;
        attestation.truncate(len);

        // collect logs
        let oxide_log = self.oxide_rot.get_measurement_log().await?;

        let mut data = vec![0u8; Log::MAX_SIZE];
        let len = hubpack::serialize(&mut data, &oxide_log)
            .map_err(|_| VmInstanceRotError::Serialize)?;
        data.truncate(len);

        let mut measurement_logs = Vec::new();
        let rot = RotType::OxidePlatform;
        measurement_logs.push(MeasurementLog { rot, data });

        measurement_logs.push(MeasurementLog {
            rot: RotType::OxideInstance,
            data: instance_conf,
        });

        // get cert chain
        let ox_cert_chain = self.oxide_rot.get_certificates().await?;

        let mut cert_chain = Vec::new();
        for cert in ox_cert_chain {
            cert_chain.push(cert.to_der()?);
        }

        Ok(types_v1::VmInstanceAttestation {
            attestation,
            cert_chain,
            measurement_logs,
        })
    }

    async fn attest2(
        &self,
        instance_conf: &VmInstanceConf,
        qualifying_data: &QualifyingData,
    ) -> Result<types_v2::VmInstanceAttestation, Self::Error> {
        use sha2::digest::{OutputSizeUser, typenum::Unsigned};
        use x509_cert::der::{EncodePem, pem::LineEnding};

        const SHA256_LEN: usize = <Sha256 as OutputSizeUser>::OutputSize::USIZE;

        // containers that map to fields of same name in
        // `types_v2::VmInstanceAttestation`
        let mut cert_chains = Vec::new();
        let mut attestations = Vec::new();
        let mut measurement_logs = Vec::new();

        let instance_conf =
            serde_json::to_string(instance_conf)?.as_bytes().to_vec();

        // Roll the VM config data (UUID & rootfs digest) into a digest with
        // the qualifying data provided by the VM instance.
        let mut msg = Sha256::new();
        msg.update(&instance_conf);
        msg.update(qualifying_data);

        measurement_logs.push(types_v2::MeasurementLog {
            rot: types_v2::RotType::Instance,
            data: instance_conf,
        });

        let res = self.helios_rot.get_certificates().await;
        let qdata = if let Ok(cert_chain) = res {
            // the QualifyingData that we bind to the attestation from the
            // Helios RoT is `sha256(instance_conf | qdata)` where `qdata` is
            // provided by the VM instance / caller.
            // Clone the sha256 state so we can add We'll need instance of this `Sha256` type
            let msg_helios = msg.clone();
            let mut qdata: [u8; 48] = [0; 48];
            qdata[..SHA256_LEN]
                .copy_from_slice(msg_helios.finalize().as_slice());
            let qdata =
                helios_rot::QualifyingData::Q48(helios_rot::Array(qdata));

            // get an attestation before we do anything w/ the cert chain.
            // This may fail, and if it does we just return the current qdata
            // for use w/ the oxide rot
            let res = self.helios_rot.attest(&qdata).await;
            if let Ok(attestation) = res {
                // we've got both the cert chain & the attestation
                // so we can safely add the cert chain to the collection
                // returned
                let mut data = Vec::new();
                for cert in cert_chain {
                    data.push(cert.to_pem(LineEnding::LF)?);
                }
                cert_chains.push(types_v2::CertChain {
                    rot: types_v2::RotType::Helios,
                    data,
                });

                // the HeliosRot only supports a single signing algorithm
                let helios_rot::Attestation::P384(attestation) = attestation;

                // "bind" the attestation from the helios rot to an attestation
                // from the oxide rot by including it in the `QualifyingData` we
                // pass to it
                msg.update(attestation.as_ref());

                attestations.push(types_v2::Attestation {
                    rot: types_v2::RotType::Helios,
                    data: attestation.as_ref().to_vec(),
                });

                // generate new oxide_rot::QualifyingData
                oxide_rot::QualifyingData::Q32(attest_data::Array(
                    msg.finalize().into(),
                ))
            } else {
                oxide_rot::QualifyingData::Q32(attest_data::Array(
                    msg.finalize().into(),
                ))
            }
        } else {
            // erorr talking to helios_rot, assume one isn't present
            oxide_rot::QualifyingData::Q32(attest_data::Array(
                msg.finalize().into(),
            ))
        };

        let attest = self.oxide_rot.attest(&qdata).await?;

        // serialize the attestation back to hubpack
        // TODO: this should be a JSON encoding
        let mut attestation = vec![0u8; OxAttestation::MAX_SIZE];
        let len = hubpack::serialize(&mut attestation, &attest)
            .map_err(|_| VmInstanceRotError::Serialize)?;
        attestation.truncate(len);

        attestations.push(types_v2::Attestation {
            rot: types_v2::RotType::Oxide,
            data: attestation.to_vec(),
        });

        // collect logs from Oxide RoT
        let oxide_log = self.oxide_rot.get_measurement_log().await?;

        let mut data = vec![0u8; Log::MAX_SIZE];
        let len = hubpack::serialize(&mut data, &oxide_log)
            .map_err(|_| VmInstanceRotError::Serialize)?;
        data.truncate(len);

        measurement_logs.push(types_v2::MeasurementLog {
            rot: types_v2::RotType::Oxide,
            data,
        });

        // collect certs from Oxide RoT
        let mut data = Vec::new();
        for cert in self.oxide_rot.get_certificates().await? {
            data.push(cert.to_pem(LineEnding::LF)?);
        }
        cert_chains.push(types_v2::CertChain {
            rot: types_v2::RotType::Oxide,
            data,
        });

        Ok(types_v2::VmInstanceAttestation {
            attestations,
            cert_chains,
            measurement_logs,
        })
    }
}

#[cfg(test)]
mod test {
    use crate::*;
    use helios_rot::HeliosRotMock;
    use oxide_rot::{
        Attestation as OxAttestation, Log, OxideRotMock, QualifyingData,
    };
    use sha2::{Digest, Sha256};
    use std::fs;
    use x509_cert::{Certificate, der::Decode};

    /// This module holds `const &str`s with paths to test data generated by
    /// build.rs
    mod config {
        include!(concat!(env!("OUT_DIR"), "/config.rs"));
    }

    /// Pull in test data generated by build.rs & create mock RoT-Rs
    fn setup() -> (VmInstanceRot, VmInstanceConf) {
        let oxide_rot = Box::new(
            OxideRotMock::load(
                config::SIGNER_PKIPATH,
                config::LOG,
                config::ATTESTATION_SIGNER,
            )
            .expect("failed to create OxAttestMock from inputs"),
        );

        let helios_rot = Box::new(
            HeliosRotMock::load(
                config::HELIOS_SIGNER_PKIPATH,
                config::HELIOS_ATTESTATION_SIGNER,
            )
            .expect("create HeliosRotMock from artifacts"),
        );

        let instance_cfg = fs::read_to_string(config::VM_INSTANCE_CFG)
            .expect("read ATTEST_INSTANCE_LOG to string");

        let instance_cfg: VmInstanceConf = serde_json::from_str(&instance_cfg)
            .expect("parse JSON from mock cfg for instance RoT");

        (VmInstanceRot::new(helios_rot, oxide_rot), instance_cfg)
    }

    fn mock_qualifying_data() -> crate::QualifyingData {
        // this digest will collect data passed from the VM down to the
        // VmInstanceRoT
        let mut digest = Sha256::new();

        // roll in a nonce
        // NOTE: in practice this will come from an external challenger
        let qdata = crate::QualifyingData::from_platform_rng()
            .expect("QualifyingData from platform RNG");
        digest.update(&qdata);

        // roll in some data from the client / VM
        // NOTE: in our initial use-case this would be the public part of a
        // cryptographic key (probably encoded as SPKI) of a cryptographic key,
        // or maybe a CSR
        let user_data = vec![b'A', 65];
        digest.update(&user_data);

        // wrap the digest in the type expected by the VmInstanceRot interface
        crate::QualifyingData::from(Into::<[u8; 32]>::into(digest.finalize()))
    }

    #[tokio::test]
    async fn attest() {
        let (attest, instance_cfg) = setup();
        let qualifying_data = mock_qualifying_data();

        let _ = attest
            .attest(&instance_cfg, &qualifying_data)
            .await
            .expect("VmInstanceRotMock attest");
    }

    #[tokio::test]
    async fn verify_cert_chain() {
        use std::fs;

        let (attest, instance_cfg) = setup();
        let qualifying_data = mock_qualifying_data();

        let plat_attest = attest
            .attest(&instance_cfg, &qualifying_data)
            .await
            .expect("VmInstanceRotMock attest");

        let root_cert = fs::read(config::PKI_ROOT).unwrap_or_else(|e| {
            panic!(
                "Read root cert for test PKI from file: {}, {e:?}",
                config::PKI_ROOT
            )
        });
        let root_cert = Certificate::load_pem_chain(&root_cert)
            .expect("Parse test root certificate");

        let mut cert_chain_pem = Vec::new();
        for cert in plat_attest.cert_chain {
            cert_chain_pem.push(
                Certificate::from_der(&cert).expect("Certificate from DER"),
            );
        }
        let verified_root = dice_verifier::verify_cert_chain(
            &cert_chain_pem,
            Some(root_cert.as_ref()),
        )
        .expect("verify cert chain");
        assert_eq!(&root_cert[0], verified_root);
    }

    #[tokio::test]
    async fn verify_attestation() {
        let (attest, instance_cfg) = setup();
        // qualifying data from VM to VmInstanceRot
        let vm_qualifying_data = mock_qualifying_data();

        let plat_attest = attest
            .attest(&instance_cfg, &vm_qualifying_data)
            .await
            .expect("VmInstanceRotMock get_cert_chain");

        // Reconstruct the 32 bytes passed from `VmInstanceAttestMock` down to
        // the RotType::OxidePlatform:
        let mut vm_rot_qualifying_data = Sha256::new();
        // reconstruct qualifying_data from VmInstanceRot
        for log in &plat_attest.measurement_logs {
            match log.rot {
                types_v1::RotType::OxideInstance => {
                    vm_rot_qualifying_data.update(&log.data)
                }
                _ => continue,
            }
        }
        vm_rot_qualifying_data.update(&vm_qualifying_data);
        let vm_rot_qualifying_data =
            crate::QualifyingData::from(Into::<[u8; 32]>::into(
                vm_rot_qualifying_data.finalize(),
            ));

        // smuggle the qualifying data from the VmInstanceRot down to the
        // oxide platform RoT through the `attest_data::QualifyingData`
        let qdata = QualifyingData::Q32(attest_data::Array(
            vm_rot_qualifying_data.into_inner(),
        ));

        // get the log from the Oxide platform RoT
        let oxlog = plat_attest.measurement_logs.iter().find_map(|log| {
            if log.rot == types_v1::RotType::OxidePlatform {
                Some(log)
            } else {
                None
            }
        });

        // put log in the form expected by the `verify_attestation` function
        let (log, _): (Log, _) = if let Some(oxlog) = oxlog {
            hubpack::deserialize(&oxlog.data)
                .expect("deserialize hubpacked log")
        } else {
            panic!("No measurement log for RotType::OxidePlatform");
        };

        // signer cert is the leaf
        let cert = Certificate::from_der(&plat_attest.cert_chain[0])
            .expect("Certificate from DER");

        let (attestation, _): (OxAttestation, _) =
            hubpack::deserialize(&plat_attest.attestation)
                .expect("deserialize attestation");

        let result = dice_verifier::oxide_rot::verify_attestation(
            &cert,
            &attestation,
            &log,
            &qdata,
        );
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn appraise_log() {
        use dice_verifier::oxide_rot::{
            Corim, MeasurementSet, ReferenceMeasurements,
        };

        let (attest, instance_cfg) = setup();
        let qualifying_data = mock_qualifying_data();

        let corim = Corim::from_file(config::CORIM).expect("Corim from file");
        let rims =
            ReferenceMeasurements::try_from(std::slice::from_ref(&corim))
                .expect("Reference integrity measurements from file");

        let plat_attest = attest
            .attest(&instance_cfg, &qualifying_data)
            .await
            .expect("VmInstanceRotMock get_cert_chain");

        // construct a `VmInstanceConf` from test data
        // this is our reference for appraising the log produced by the
        // `RotType::OxideInstance`
        let instance_rim = fs::read_to_string(config::VM_INSTANCE_CFG)
            .expect("read ATTEST_INSTANCE_LOG to string");
        let instance_rim: VmInstanceConf = serde_json::from_str(&instance_rim)
            .expect("parse JSON from rim for instance RoT log");

        for log in &plat_attest.measurement_logs {
            match log.rot {
                types_v1::RotType::OxidePlatform => {
                    // use dice-verifier crate to use the RIMs to appraise the
                    // log from the OxidePlatform RoT
                    let (log, _): (Log, _) = hubpack::deserialize(&log.data)
                        .expect("deserialize hubpacked log");
                    let mut cert_chain_pem = Vec::new();
                    for cert in &plat_attest.cert_chain {
                        cert_chain_pem.push(
                            Certificate::from_der(&cert)
                                .expect("Certificate from DER"),
                        );
                    }

                    let measurements =
                        MeasurementSet::from_artifacts(&cert_chain_pem, &log)
                            .expect("MeasurementSet from PkiPath and Log");

                    let result = dice_verifier::oxide_rot::verify_measurements(
                        &measurements,
                        &rims,
                    );
                    assert!(result.is_ok());
                }
                types_v1::RotType::OxideInstance => {
                    // compare log / config description from the OxideInstance
                    // RoT to the reference from the config reference
                    let instance_cfg = std::str::from_utf8(&log.data)
                        .expect("utf8 from log data");
                    let instance_cfg: VmInstanceConf =
                        serde_json::from_str(instance_cfg)
                            .expect("parse JSON from log data");

                    assert_eq!(instance_rim, instance_cfg);
                }
            }
        }
    }
}
