pub mod ab_slot;
pub mod backend;
pub mod eeprom;
pub mod health_probe;
pub mod models;
pub mod qsdk;
pub mod rf_diag;
pub mod u7_tools;

pub use ab_slot::{BootSlot, BootselRecord, BOOTSEL_MAGIC};
pub use backend::{
    detect_linux_hardware_mac, has_wired_uplink_carrier, is_swconfig_dual_port_ap,
    parse_swconfig_port_link, wired_uplink_port, ClientTelemetry, DeviceTelemetry, HardwareBackend,
    LldpNeighbor, NativeLinuxBackend, RadioTelemetry, SimBackend, VapTelemetry,
};
pub use eeprom::{lookup_model, parse_ubnt_eeprom, BoardIdentity, ModelInfo};
pub use health_probe::{probe_tcp, HealthProbeReport};
pub use models::{
    inspect_firmware_blob, lookup_by_slug, lookup_by_systemid, BuildTrack, FdtModelMatch,
    FirmwareChunk, FirmwareInspection, FitInfo, Fwx0Info, HardwareModelProfile, SupportTier,
    TarMember, ALL_MODELS,
};
pub use rf_diag::{
    analyze_stock_unifi_snapshots, apply_linux_radio_tuning, band_to_phy_idx,
    collect_native_rf_diagnostics, evaluate_mesh_findings, parse_iw_station_dump_detailed,
    parse_iw_survey_in_use, parse_ping_output, read_phy_debugfs, FindingSeverity,
    GatewayLatencyStats, MeshFinding, PhyDebugfsState, RadioRfDiag, RadioTuneRequest,
    RfDiagnosticsReport, StationRfDiag, StationWeightSpec, SurveyCounters, UplinkRfDiag, VapRfDiag,
};
pub use u7_tools::{
    rekey_ipq53xx_uboot, rekey_ipq53xx_uboot_filtered, RekeyReport, U7ToolError,
};
