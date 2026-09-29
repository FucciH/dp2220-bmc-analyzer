"""Reviewed assertion severity mappings from DP2220 alarm list V09.

Only sensor/event/severity metadata is retained; no simulation commands or
credentials. Root cause and corrective actions remain separate diagnostics.
"""

SOURCE = "DP2220 告警清单与告警处理 V09（2026-01-21），告警清单与告警处理工作表"

# event -> severity -> exact sensor names
ASSERTION_CATALOG = {
  "lower non-critical going low": {
    "warning": [
      "p12v_psu",
      "p5v_aux",
      "p3v3_aux",
      "p5v",
      "p3v3",
      "p3v_bat",
      "pvccin_cpu0",
      "pvccin_cpu1",
      "pvccd_cpu0",
      "pvccd_cpu1",
      "p2v5_bmc_aux",
      "p1v8_pch_aux",
      "pvccfivra_cpu0",
      "pvccfaon_cpu0",
      "pvccfa_ehv_cpu0",
      "pvccfivra_cpu1",
      "pvccfaon_cpu1",
      "pvccfa_ehv_cpu1",
      "s4_gpu_tlmit",
      "s5_gpu_tlmit",
      "s6_gpu_tlmit",
      "s1_gpu_tlmit",
      "s2_gpu_tlmit",
      "s3_gpu_tlmit",
      "s7_gpu_tlmit",
      "s8_gpu_tlmit"
    ]
  },
  "lower critical going low": {
    "critical": [
      "p12v_psu",
      "p5v_aux",
      "p3v3_aux",
      "p5v",
      "p3v3",
      "p3v_bat",
      "pvccin_cpu0",
      "pvccin_cpu1",
      "pvccd_cpu0",
      "pvccd_cpu1",
      "p2v5_bmc_aux",
      "p1v8_pch_aux",
      "pvccfivra_cpu0",
      "pvccfaon_cpu0",
      "pvccfa_ehv_cpu0",
      "pvccfivra_cpu1",
      "pvccfaon_cpu1",
      "pvccfa_ehv_cpu1",
      "s4_gpu_tlmit",
      "s5_gpu_tlmit",
      "s6_gpu_tlmit",
      "s1_gpu_tlmit",
      "s2_gpu_tlmit",
      "s3_gpu_tlmit",
      "fan1_f_speed",
      "fan1_r_speed",
      "fan2_f_speed",
      "fan2_r_speed",
      "fan3_f_speed",
      "fan3_r_speed",
      "fan4_f_speed",
      "fan4_r_speed",
      "s7_gpu_tlmit",
      "s8_gpu_tlmit"
    ]
  },
  "lower non-recoverable going low": {
    "critical": [
      "p12v_psu",
      "p5v_aux",
      "p3v3_aux",
      "p5v",
      "p3v3",
      "p3v_bat",
      "pvccin_cpu0",
      "pvccin_cpu1",
      "pvccd_cpu0",
      "pvccd_cpu1",
      "p2v5_bmc_aux",
      "p1v8_pch_aux",
      "pvccfivra_cpu0",
      "pvccfaon_cpu0",
      "pvccfa_ehv_cpu0",
      "pvccfivra_cpu1",
      "pvccfaon_cpu1",
      "pvccfa_ehv_cpu1"
    ]
  },
  "upper non-critical going high": {
    "warning": [
      "p12v_psu",
      "p5v_aux",
      "p3v3_aux",
      "p5v",
      "p3v3",
      "p3v_bat",
      "pvccin_cpu0",
      "pvccin_cpu1",
      "pvccd_cpu0",
      "pvccd_cpu1",
      "p2v5_bmc_aux",
      "p1v8_pch_aux",
      "pvccfivra_cpu0",
      "pvccfaon_cpu0",
      "pvccfa_ehv_cpu0",
      "pvccfivra_cpu1",
      "pvccfaon_cpu1",
      "pvccfa_ehv_cpu1",
      "cpu0_temp",
      "cpu0_dts_temp",
      "cpu0_vr_temp",
      "cpu1_temp",
      "cpu1_dts_temp",
      "cpu1_vr_temp",
      "pch_temp",
      "cpu_utilization",
      "mem_utilization",
      "cpu0_dimm_temp",
      "cpu1_dimm_temp",
      "m2_0_outlet_temp",
      "ocp0_temp",
      "m2_1_outlet_temp",
      "ocp0_op_temp",
      "ocp0_inlet_temp",
      "inlet_temp",
      "sata_disk_temp",
      "fio_hddbp_temp",
      "io3_diskbp_temp",
      "io2_inlet_temp",
      "s4_nic_temp",
      "s5_nic_temp",
      "s6_nic_temp",
      "s4_nic_op_temp",
      "s5_nic_op_temp",
      "s6_nic_op_temp",
      "io1_retimertemp",
      "io2_retimertemp",
      "io3_retimertemp",
      "raid_temp",
      "s4_gpu_temp",
      "s5_gpu_temp",
      "s6_gpu_temp",
      "s4_gpu_hbm_temp",
      "s5_gpu_hbm_temp",
      "s6_gpu_hbm_temp",
      "io1_inlet_temp",
      "s1_nic_temp",
      "s2_nic_temp",
      "s3_nic_temp",
      "s1_nic_op_temp",
      "s2_nic_op_temp",
      "s3_nic_op_temp",
      "s1_gpu_temp",
      "s2_gpu_temp",
      "s3_gpu_temp",
      "s1_gpu_hbm_temp",
      "s2_gpu_hbm_temp",
      "s3_gpu_hbm_temp",
      "psu0_inlet_temp",
      "psu1_inlet_temp",
      "io3_inlet_temp",
      "s7_nic_temp",
      "s8_nic_temp",
      "s7_nic_op_temp",
      "s8_nic_op_temp",
      "fio_u.2_temp",
      "io3_u.2_temp",
      "s7_gpu_temp",
      "s8_gpu_temp",
      "s7_gpu_hbm_temp",
      "s8_gpu_hbm_temp"
    ]
  },
  "upper critical going high": {
    "critical": [
      "p12v_psu",
      "p5v_aux",
      "p3v3_aux",
      "p5v",
      "p3v3",
      "p3v_bat",
      "pvccin_cpu0",
      "pvccin_cpu1",
      "pvccd_cpu0",
      "pvccd_cpu1",
      "p2v5_bmc_aux",
      "p1v8_pch_aux",
      "pvccfivra_cpu0",
      "pvccfaon_cpu0",
      "pvccfa_ehv_cpu0",
      "pvccfivra_cpu1",
      "pvccfaon_cpu1",
      "pvccfa_ehv_cpu1",
      "cpu0_temp",
      "cpu0_dts_temp",
      "cpu0_vr_temp",
      "cpu1_temp",
      "cpu1_dts_temp",
      "cpu1_vr_temp",
      "pch_temp",
      "cpu_utilization",
      "mem_utilization",
      "cpu0_dimm_temp",
      "cpu1_dimm_temp",
      "m2_0_outlet_temp",
      "ocp0_temp",
      "m2_1_outlet_temp",
      "ocp0_op_temp",
      "ocp0_inlet_temp",
      "inlet_temp",
      "sata_disk_temp",
      "fio_hddbp_temp",
      "io3_diskbp_temp",
      "io2_inlet_temp",
      "s4_nic_temp",
      "s5_nic_temp",
      "s6_nic_temp",
      "s4_nic_op_temp",
      "s5_nic_op_temp",
      "s6_nic_op_temp",
      "io1_retimertemp",
      "io2_retimertemp",
      "io3_retimertemp",
      "raid_temp",
      "s4_gpu_temp",
      "s5_gpu_temp",
      "s6_gpu_temp",
      "s4_gpu_hbm_temp",
      "s5_gpu_hbm_temp",
      "s6_gpu_hbm_temp",
      "io1_inlet_temp",
      "s1_nic_temp",
      "s2_nic_temp",
      "s3_nic_temp",
      "s1_nic_op_temp",
      "s2_nic_op_temp",
      "s3_nic_op_temp",
      "s1_gpu_temp",
      "s2_gpu_temp",
      "s3_gpu_temp",
      "s1_gpu_hbm_temp",
      "s2_gpu_hbm_temp",
      "s3_gpu_hbm_temp",
      "psu0_inlet_temp",
      "psu1_inlet_temp",
      "io3_inlet_temp",
      "s7_nic_temp",
      "s8_nic_temp",
      "s7_nic_op_temp",
      "s8_nic_op_temp",
      "fio_u.2_temp",
      "io3_u.2_temp",
      "s7_gpu_temp",
      "s8_gpu_temp",
      "s7_gpu_hbm_temp",
      "s8_gpu_hbm_temp"
    ]
  },
  "upper non-recoverable going high": {
    "critical": [
      "p12v_psu",
      "p5v_aux",
      "p3v3_aux",
      "p5v",
      "p3v3",
      "p3v_bat",
      "pvccin_cpu0",
      "pvccin_cpu1",
      "pvccd_cpu0",
      "pvccd_cpu1",
      "p2v5_bmc_aux",
      "p1v8_pch_aux",
      "pvccfivra_cpu0",
      "pvccfaon_cpu0",
      "pvccfa_ehv_cpu0",
      "pvccfivra_cpu1",
      "pvccfaon_cpu1",
      "pvccfa_ehv_cpu1"
    ]
  },
  "correctable ecc": {
    "warning": [
      "dimm000",
      "dimm001",
      "dimm010",
      "dimm011",
      "dimm020",
      "dimm021",
      "dimm030",
      "dimm031",
      "dimm040",
      "dimm041",
      "dimm050",
      "dimm051",
      "dimm060",
      "dimm061",
      "dimm070",
      "dimm071",
      "dimm100",
      "dimm101",
      "dimm110",
      "dimm111",
      "dimm120",
      "dimm121",
      "dimm130",
      "dimm131",
      "dimm140",
      "dimm141",
      "dimm150",
      "dimm151",
      "dimm160",
      "dimm161",
      "dimm170",
      "dimm171"
    ]
  },
  "uncorrectable ecc": {
    "critical": [
      "dimm000",
      "dimm001",
      "dimm010",
      "dimm011",
      "dimm020",
      "dimm021",
      "dimm030",
      "dimm031",
      "dimm040",
      "dimm041",
      "dimm050",
      "dimm051",
      "dimm060",
      "dimm061",
      "dimm070",
      "dimm071",
      "dimm100",
      "dimm101",
      "dimm110",
      "dimm111",
      "dimm120",
      "dimm121",
      "dimm130",
      "dimm131",
      "dimm140",
      "dimm141",
      "dimm150",
      "dimm151",
      "dimm160",
      "dimm161",
      "dimm170",
      "dimm171"
    ]
  },
  "parity": {
    "critical": [
      "dimm000",
      "dimm001",
      "dimm010",
      "dimm011",
      "dimm020",
      "dimm021",
      "dimm030",
      "dimm031",
      "dimm040",
      "dimm041",
      "dimm050",
      "dimm051",
      "dimm060",
      "dimm061",
      "dimm070",
      "dimm071",
      "dimm100",
      "dimm101",
      "dimm110",
      "dimm111",
      "dimm120",
      "dimm121",
      "dimm130",
      "dimm131",
      "dimm140",
      "dimm141",
      "dimm150",
      "dimm151",
      "dimm160",
      "dimm161",
      "dimm170",
      "dimm171"
    ]
  },
  "memory scrub failed": {
    "critical": [
      "dimm000",
      "dimm001",
      "dimm010",
      "dimm011",
      "dimm020",
      "dimm021",
      "dimm030",
      "dimm031",
      "dimm040",
      "dimm041",
      "dimm050",
      "dimm051",
      "dimm060",
      "dimm061",
      "dimm070",
      "dimm071",
      "dimm100",
      "dimm101",
      "dimm110",
      "dimm111",
      "dimm120",
      "dimm121",
      "dimm130",
      "dimm131",
      "dimm140",
      "dimm141",
      "dimm150",
      "dimm151",
      "dimm160",
      "dimm161",
      "dimm170",
      "dimm171"
    ]
  },
  "memory device disabled": {
    "warning": [
      "dimm000",
      "dimm001",
      "dimm010",
      "dimm011",
      "dimm020",
      "dimm021",
      "dimm030",
      "dimm031",
      "dimm040",
      "dimm041",
      "dimm050",
      "dimm051",
      "dimm060",
      "dimm061",
      "dimm070",
      "dimm071",
      "dimm100",
      "dimm101",
      "dimm110",
      "dimm111",
      "dimm120",
      "dimm121",
      "dimm130",
      "dimm131",
      "dimm140",
      "dimm141",
      "dimm150",
      "dimm151",
      "dimm160",
      "dimm161",
      "dimm170",
      "dimm171"
    ]
  },
  "correctable ecc logging limit reached": {
    "warning": [
      "dimm000",
      "dimm001",
      "dimm010",
      "dimm011",
      "dimm020",
      "dimm021",
      "dimm030",
      "dimm031",
      "dimm040",
      "dimm041",
      "dimm050",
      "dimm051",
      "dimm060",
      "dimm061",
      "dimm070",
      "dimm071",
      "dimm100",
      "dimm101",
      "dimm110",
      "dimm111",
      "dimm120",
      "dimm121",
      "dimm130",
      "dimm131",
      "dimm140",
      "dimm141",
      "dimm150",
      "dimm151",
      "dimm160",
      "dimm161",
      "dimm170",
      "dimm171"
    ]
  },
  "presence detected": {
    "ok": [
      "dimm000",
      "dimm001",
      "dimm010",
      "dimm011",
      "dimm020",
      "dimm021",
      "dimm030",
      "dimm031",
      "dimm040",
      "dimm041",
      "dimm050",
      "dimm051",
      "dimm060",
      "dimm061",
      "dimm070",
      "dimm071",
      "dimm100",
      "dimm101",
      "dimm110",
      "dimm111",
      "dimm120",
      "dimm121",
      "dimm130",
      "dimm131",
      "dimm140",
      "dimm141",
      "dimm150",
      "dimm151",
      "dimm160",
      "dimm161",
      "dimm170",
      "dimm171",
      "cpu0_status",
      "cpu1_status",
      "psu0_status",
      "psu1_status"
    ]
  },
  "configuration error": {
    "critical": [
      "dimm000",
      "dimm001",
      "dimm010",
      "dimm011",
      "dimm020",
      "dimm021",
      "dimm030",
      "dimm031",
      "dimm040",
      "dimm041",
      "dimm050",
      "dimm051",
      "dimm060",
      "dimm061",
      "dimm070",
      "dimm071",
      "dimm100",
      "dimm101",
      "dimm110",
      "dimm111",
      "dimm120",
      "dimm121",
      "dimm130",
      "dimm131",
      "dimm140",
      "dimm141",
      "dimm150",
      "dimm151",
      "dimm160",
      "dimm161",
      "dimm170",
      "dimm171",
      "cpu0_status",
      "cpu1_status"
    ]
  },
  "spare": {
    "critical": [
      "dimm000",
      "dimm001",
      "dimm010",
      "dimm011",
      "dimm020",
      "dimm021",
      "dimm030",
      "dimm031",
      "dimm040",
      "dimm041",
      "dimm050",
      "dimm051",
      "dimm060",
      "dimm061",
      "dimm070",
      "dimm071",
      "dimm100",
      "dimm101",
      "dimm110",
      "dimm111",
      "dimm120",
      "dimm121",
      "dimm130",
      "dimm131",
      "dimm140",
      "dimm141",
      "dimm150",
      "dimm151",
      "dimm160",
      "dimm161",
      "dimm170",
      "dimm171"
    ]
  },
  "throttled": {
    "critical": [
      "dimm000",
      "dimm001",
      "dimm010",
      "dimm011",
      "dimm020",
      "dimm021",
      "dimm030",
      "dimm031",
      "dimm040",
      "dimm041",
      "dimm050",
      "dimm051",
      "dimm060",
      "dimm061",
      "dimm070",
      "dimm071",
      "dimm100",
      "dimm101",
      "dimm110",
      "dimm111",
      "dimm120",
      "dimm121",
      "dimm130",
      "dimm131",
      "dimm140",
      "dimm141",
      "dimm150",
      "dimm151",
      "dimm160",
      "dimm161",
      "dimm170",
      "dimm171",
      "cpu0_status",
      "cpu1_status"
    ]
  },
  "critical overtemperature": {
    "critical": [
      "dimm000",
      "dimm001",
      "dimm010",
      "dimm011",
      "dimm020",
      "dimm021",
      "dimm030",
      "dimm031",
      "dimm040",
      "dimm041",
      "dimm050",
      "dimm051",
      "dimm060",
      "dimm061",
      "dimm070",
      "dimm071",
      "dimm100",
      "dimm101",
      "dimm110",
      "dimm111",
      "dimm120",
      "dimm121",
      "dimm130",
      "dimm131",
      "dimm140",
      "dimm141",
      "dimm150",
      "dimm151",
      "dimm160",
      "dimm161",
      "dimm170",
      "dimm171"
    ]
  },
  "nmi/diag interrupt": {
    "critical": [
      "slot0_status",
      "slot1_status",
      "slot2_status",
      "slot3_status",
      "slot4_status",
      "slot5_status",
      "slot6_status",
      "slot7_status",
      "slot8_status",
      "pcie_internal",
      "pcie10_status",
      "pcie11_status",
      "pcie12_status",
      "pcie13_status",
      "pcie14_status",
      "pcie15_status"
    ]
  },
  "bus timeout": {
    "critical": [
      "slot0_status",
      "slot1_status",
      "slot2_status",
      "slot3_status",
      "slot4_status",
      "slot5_status",
      "slot6_status",
      "slot7_status",
      "slot8_status",
      "pcie_internal",
      "pcie10_status",
      "pcie11_status",
      "pcie12_status",
      "pcie13_status",
      "pcie14_status",
      "pcie15_status"
    ]
  },
  "i/o channel check nmi": {
    "critical": [
      "slot0_status",
      "slot1_status",
      "slot2_status",
      "slot3_status",
      "slot4_status",
      "slot5_status",
      "slot6_status",
      "slot7_status",
      "slot8_status",
      "pcie_internal",
      "pcie10_status",
      "pcie11_status",
      "pcie12_status",
      "pcie13_status",
      "pcie14_status",
      "pcie15_status"
    ]
  },
  "software nmi": {
    "critical": [
      "slot0_status",
      "slot1_status",
      "slot2_status",
      "slot3_status",
      "slot4_status",
      "slot5_status",
      "slot6_status",
      "slot7_status",
      "slot8_status",
      "pcie_internal",
      "pcie10_status",
      "pcie11_status",
      "pcie12_status",
      "pcie13_status",
      "pcie14_status",
      "pcie15_status"
    ]
  },
  "pci perr": {
    "critical": [
      "slot0_status",
      "slot1_status",
      "slot2_status",
      "slot3_status",
      "slot4_status",
      "slot5_status",
      "slot6_status",
      "slot7_status",
      "slot8_status",
      "pcie_internal",
      "pcie10_status",
      "pcie11_status",
      "pcie12_status",
      "pcie13_status",
      "pcie14_status",
      "pcie15_status"
    ]
  },
  "pci serr": {
    "critical": [
      "slot0_status",
      "slot1_status",
      "slot2_status",
      "slot3_status",
      "slot4_status",
      "slot5_status",
      "slot6_status",
      "slot7_status",
      "slot8_status",
      "pcie_internal",
      "pcie10_status",
      "pcie11_status",
      "pcie12_status",
      "pcie13_status",
      "pcie14_status",
      "pcie15_status"
    ]
  },
  "eisa failsafe timeout": {
    "critical": [
      "slot0_status",
      "slot1_status",
      "slot2_status",
      "slot3_status",
      "slot4_status",
      "slot5_status",
      "slot6_status",
      "slot7_status",
      "slot8_status",
      "pcie_internal",
      "pcie10_status",
      "pcie11_status",
      "pcie12_status",
      "pcie13_status",
      "pcie14_status",
      "pcie15_status"
    ]
  },
  "bus correctable error": {
    "warning": [
      "slot0_status",
      "slot1_status",
      "slot2_status",
      "slot3_status",
      "slot4_status",
      "slot5_status",
      "slot6_status",
      "slot7_status",
      "slot8_status",
      "pcie_internal",
      "pcie10_status",
      "pcie11_status",
      "pcie12_status",
      "pcie13_status",
      "pcie14_status",
      "pcie15_status"
    ]
  },
  "bus uncorrectable error": {
    "critical": [
      "slot0_status",
      "slot1_status",
      "slot2_status",
      "slot3_status",
      "slot4_status",
      "slot5_status",
      "slot6_status",
      "slot7_status",
      "slot8_status",
      "pcie_internal",
      "pcie10_status",
      "pcie11_status",
      "pcie12_status",
      "pcie13_status",
      "pcie14_status",
      "pcie15_status"
    ]
  },
  "fatal nmi": {
    "critical": [
      "slot0_status",
      "slot1_status",
      "slot2_status",
      "slot3_status",
      "slot4_status",
      "slot5_status",
      "slot6_status",
      "slot7_status",
      "slot8_status",
      "pcie_internal",
      "pcie10_status",
      "pcie11_status",
      "pcie12_status",
      "pcie13_status",
      "pcie14_status",
      "pcie15_status"
    ]
  },
  "bus fatal error": {
    "critical": [
      "slot0_status",
      "slot1_status",
      "slot2_status",
      "slot3_status",
      "slot4_status",
      "slot5_status",
      "slot6_status",
      "slot7_status",
      "slot8_status",
      "pcie_internal",
      "pcie10_status",
      "pcie11_status",
      "pcie12_status",
      "pcie13_status",
      "pcie14_status",
      "pcie15_status"
    ]
  },
  "bus degraded": {
    "warning": [
      "slot0_status",
      "slot1_status",
      "slot2_status",
      "slot3_status",
      "slot4_status",
      "slot5_status",
      "slot6_status",
      "slot7_status",
      "slot8_status",
      "pcie_internal",
      "pcie10_status",
      "pcie11_status",
      "pcie12_status",
      "pcie13_status",
      "pcie14_status",
      "pcie15_status"
    ]
  },
  "initiated by power up": {
    "ok": [
      "sysrestart"
    ]
  },
  "initiated by hard reset": {
    "ok": [
      "sysrestart"
    ]
  },
  "initiated by warm reset": {
    "ok": [
      "sysrestart"
    ]
  },
  "user requested pxe boot": {
    "ok": [
      "sysrestart"
    ]
  },
  "automatic boot to diagnostic": {
    "ok": [
      "sysrestart"
    ]
  },
  "os initiated hard reset": {
    "ok": [
      "sysrestart"
    ]
  },
  "os initiated warm reset": {
    "ok": [
      "sysrestart"
    ]
  },
  "system restart": {
    "ok": [
      "sysrestart"
    ]
  },
  "unknown error": {
    "critical": [
      "bios_boot_up"
    ]
  },
  "unknown hang": {
    "critical": [
      "bios_boot_up"
    ],
    "ok": [
      "bios_post_comp"
    ]
  },
  "unknown progress": {
    "ok": [
      "bios_boot_up"
    ]
  },
  "log area reset/cleared": {
    "ok": [
      "event_log"
    ]
  },
  "log full": {
    "ok": [
      "event_log"
    ]
  },
  "log almost full": {
    "ok": [
      "event_log"
    ]
  },
  "timer expired": {
    "critical": [
      "watchdog2"
    ]
  },
  "hard reset": {
    "critical": [
      "watchdog2"
    ]
  },
  "power down": {
    "critical": [
      "watchdog2"
    ]
  },
  "power cycle": {
    "critical": [
      "watchdog2"
    ]
  },
  "timer interrupt": {
    "critical": [
      "watchdog2"
    ]
  },
  "ierr": {
    "critical": [
      "cpu0_status",
      "cpu1_status"
    ]
  },
  "thermal trip": {
    "critical": [
      "cpu0_status",
      "cpu1_status"
    ]
  },
  "frb2/hang in post failure": {
    "critical": [
      "cpu0_status",
      "cpu1_status"
    ]
  },
  "uncorrectable machine check exception": {
    "critical": [
      "cpu0_status",
      "cpu1_status"
    ]
  },
  "correctable machine check error": {
    "critical": [
      "cpu0_status",
      "cpu1_status"
    ]
  },
  "s0/g0: working": {
    "ok": [
      "acpi_state"
    ]
  },
  "s5/g2: soft-off": {
    "ok": [
      "acpi_state"
    ]
  },
  "drive present": {
    "ok": [
      "u.2_f0_status",
      "u.2_f1_status",
      "u.2_f2_status",
      "u.2_f3_status",
      "u.2_f4_status",
      "u.2_f5_status",
      "u.2_f6_status",
      "u.2_f7_status",
      "u.2_f8_status",
      "u.2_f9_status",
      "u.2_f10_status",
      "u.2_f11_status",
      "u.2_f12_status",
      "u.2_f13_status",
      "u.2_f14_status",
      "u.2_f15_status",
      "u.2_f16_status",
      "u.2_f17_status",
      "u.2_f18_status",
      "u.2_f19_status",
      "u.2_f20_status",
      "u.2_f21_status",
      "u.2_f22_status",
      "u.2_f23_status",
      "u.2_r1_status",
      "u.2_r2_status",
      "u.2_r3_status",
      "u.2_r4_status",
      "disk0_status",
      "disk1_status",
      "disk2_status",
      "disk3_status",
      "disk4_status",
      "disk5_status",
      "disk6_status",
      "disk7_status",
      "disk8_status",
      "disk9_status",
      "disk10_status",
      "disk11_status",
      "disk12_status",
      "disk13_status",
      "disk14_status",
      "disk15_status",
      "disk16_status",
      "disk17_status",
      "disk18_status",
      "disk19_status",
      "disk20_status",
      "disk21_status",
      "disk22_status",
      "disk23_status",
      "disk_r1_status",
      "disk_r2_status",
      "disk_r3_status",
      "disk_r4_status"
    ]
  },
  "drive fault": {
    "critical": [
      "u.2_f0_status",
      "u.2_f1_status",
      "u.2_f2_status",
      "u.2_f3_status",
      "u.2_f4_status",
      "u.2_f5_status",
      "u.2_f6_status",
      "u.2_f7_status",
      "u.2_f8_status",
      "u.2_f9_status",
      "u.2_f10_status",
      "u.2_f11_status",
      "u.2_f12_status",
      "u.2_f13_status",
      "u.2_f14_status",
      "u.2_f15_status",
      "u.2_f16_status",
      "u.2_f17_status",
      "u.2_f18_status",
      "u.2_f19_status",
      "u.2_f20_status",
      "u.2_f21_status",
      "u.2_f22_status",
      "u.2_f23_status",
      "u.2_r1_status",
      "u.2_r2_status",
      "u.2_r3_status",
      "u.2_r4_status",
      "disk0_status",
      "disk1_status",
      "disk2_status",
      "disk3_status",
      "disk4_status",
      "disk5_status",
      "disk6_status",
      "disk7_status",
      "disk8_status",
      "disk9_status",
      "disk10_status",
      "disk11_status",
      "disk12_status",
      "disk13_status",
      "disk14_status",
      "disk15_status",
      "disk16_status",
      "disk17_status",
      "disk18_status",
      "disk19_status",
      "disk20_status",
      "disk21_status",
      "disk22_status",
      "disk23_status",
      "disk_r1_status",
      "disk_r2_status",
      "disk_r3_status",
      "disk_r4_status"
    ]
  },
  "rebuild in progress": {
    "ok": [
      "u.2_f0_status",
      "u.2_f1_status",
      "u.2_f2_status",
      "u.2_f3_status",
      "u.2_f4_status",
      "u.2_f5_status",
      "u.2_f6_status",
      "u.2_f7_status",
      "u.2_f8_status",
      "u.2_f9_status",
      "u.2_f10_status",
      "u.2_f11_status",
      "u.2_f12_status",
      "u.2_f13_status",
      "u.2_f14_status",
      "u.2_f15_status",
      "u.2_f16_status",
      "u.2_f17_status",
      "u.2_f18_status",
      "u.2_f19_status",
      "u.2_f20_status",
      "u.2_f21_status",
      "u.2_f22_status",
      "u.2_f23_status",
      "u.2_r1_status",
      "u.2_r2_status",
      "u.2_r3_status",
      "u.2_r4_status",
      "disk0_status",
      "disk1_status",
      "disk2_status",
      "disk3_status",
      "disk4_status",
      "disk5_status",
      "disk6_status",
      "disk7_status",
      "disk8_status",
      "disk9_status",
      "disk10_status",
      "disk11_status",
      "disk12_status",
      "disk13_status",
      "disk14_status",
      "disk15_status",
      "disk16_status",
      "disk17_status",
      "disk18_status",
      "disk19_status",
      "disk20_status",
      "disk21_status",
      "disk22_status",
      "disk23_status",
      "disk_r1_status",
      "disk_r2_status",
      "disk_r3_status",
      "disk_r4_status"
    ]
  },
  "failure detected": {
    "critical": [
      "psu0_status",
      "psu1_status"
    ]
  },
  "predictive failure": {
    "critical": [
      "psu0_status",
      "psu1_status"
    ]
  },
  "power supply ac lost": {
    "critical": [
      "psu0_status",
      "psu1_status"
    ]
  },
  "redundancy lost": {
    "critical": [
      "psu_redundancy",
      "fan_redundancy"
    ]
  },
  "present": {
    "ok": [
      "fan1_status",
      "fan2_status",
      "fan3_status",
      "fan4_status"
    ]
  },
  "absent": {
    "warning": [
      "fan1_status",
      "fan2_status",
      "fan3_status",
      "fan4_status"
    ]
  },
  "state asserted": {
    "ok": [
      "time_sync_fail",
      "m2_0_present",
      "m2_1_present",
      "bmc_power_off",
      "bmc_power_on",
      "bmc_power_cycle",
      "bmc_power_reset",
      "bmc_diag_int",
      "bmc_soft_off",
      "bmc_smi_int",
      "uid_button",
      "ac_power_on"
    ]
  },
  "device enabled": {
    "ok": [
      "bmc_boot_up"
    ]
  },
  "power button pressed": {
    "ok": [
      "power_button"
    ]
  },
  "run-time critical stop": {
    "critical": [
      "os_bsod"
    ]
  },
  "ssl certificate is about to expire or has expired": {
    "critical": [
      "ssl_cert_expiry"
    ]
  }
}
