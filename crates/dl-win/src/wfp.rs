use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::net::Ipv4Addr;
use std::os::windows::ffi::OsStrExt;
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{ERROR_SUCCESS, HANDLE};
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterAdd0, FwpmFilterCreateEnumHandle0,
    FwpmFilterDeleteByKey0, FwpmFilterDestroyEnumHandle0, FwpmFilterEnum0, FwpmFreeMemory0,
    FwpmProviderAdd0, FwpmProviderGetByKey0, FwpmSubLayerAdd0, FwpmSubLayerGetByKey0,
    FwpmTransactionAbort0, FwpmTransactionBegin0, FwpmTransactionCommit0,
    FWPM_CONDITION_IP_REMOTE_ADDRESS, FWPM_CONDITION_IP_REMOTE_PORT,
    FWPM_FILTER0, FWPM_FILTER_CONDITION0, FWPM_FILTER_ENUM_TEMPLATE0, FWPM_FILTER_FLAG_PERSISTENT,
    FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_PROVIDER0, FWPM_PROVIDER_FLAG_PERSISTENT,
    FWPM_SUBLAYER0, FWPM_SUBLAYER_FLAG_PERSISTENT, FWP_ACTION_BLOCK, FWP_CONDITION_VALUE0,
    FWP_MATCH_EQUAL, FWP_UINT16, FWP_V4_ADDR_AND_MASK, FWP_V4_ADDR_MASK,
};

use crate::protected::is_protected_ipv4;

/// RPC_C_AUTHN_WINNT = 10
const RPC_C_AUTHN_WINNT: u32 = 10;

/// Fixed provider GUID for DopamineLevel WFP filters.
pub const PROVIDER_GUID: GUID = GUID {
    data1: 0x8b4a_91c2,
    data2: 0x4f3d,
    data3: 0x4b1a,
    data4: [0x91, 0x2c, 0x55, 0x77, 0xde, 0xad, 0xbe, 0xef],
};

/// Fixed high-priority sublayer GUID for DopamineLevel WFP filters.
pub const SUBLAYER_GUID: GUID = GUID {
    data1: 0x8b4a_91c3,
    data2: 0x4f3d,
    data3: 0x4b1a,
    data4: [0x91, 0x2c, 0x55, 0x77, 0xde, 0xad, 0xbe, 0x01],
};

/// Well-known public DoH/DoT resolvers to block on port 443 when DoH suppression is enabled.
pub const PUBLIC_DOH_IPV4S: &[Ipv4Addr] = &[
    Ipv4Addr::new(1, 1, 1, 1),
    Ipv4Addr::new(1, 0, 0, 1),
    Ipv4Addr::new(8, 8, 8, 8),
    Ipv4Addr::new(8, 8, 4, 4),
    Ipv4Addr::new(9, 9, 9, 9),
    Ipv4Addr::new(149, 112, 112, 112),
    Ipv4Addr::new(208, 67, 222, 222),
    Ipv4Addr::new(208, 67, 220, 220),
];

fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

pub struct WfpController {
    engine: HANDLE,
}

// WFP engine handle is only accessed under the daemon's synchronized lock
unsafe impl Send for WfpController {}

impl WfpController {
    pub fn open() -> Result<Self, String> {
        unsafe {
            let mut engine: HANDLE = std::ptr::null_mut();
            let status = FwpmEngineOpen0(
                std::ptr::null(),
                RPC_C_AUTHN_WINNT,
                std::ptr::null(),
                std::ptr::null(),
                &mut engine,
            );
            if status != ERROR_SUCCESS || engine.is_null() {
                return Err(format!("FwpmEngineOpen0 failed: 0x{:08X}", status));
            }
            let ctrl = Self { engine };
            ctrl.ensure_provider_and_sublayer()?;
            Ok(ctrl)
        }
    }

    fn ensure_provider_and_sublayer(&self) -> Result<(), String> {
        unsafe {
            // 1. Ensure Provider
            let mut existing_prov: *mut FWPM_PROVIDER0 = std::ptr::null_mut();
            if FwpmProviderGetByKey0(self.engine, &PROVIDER_GUID, &mut existing_prov)
                == ERROR_SUCCESS
            {
                if !existing_prov.is_null() {
                    FwpmFreeMemory0(&mut existing_prov as *mut _ as *mut *mut std::ffi::c_void);
                }
            } else {
                let mut name = to_wide("Control Provider");
                let mut desc = to_wide("Control kernel-backed lockout filter provider");
                let mut prov: FWPM_PROVIDER0 = std::mem::zeroed();
                prov.providerKey = PROVIDER_GUID;
                prov.displayData.name = name.as_mut_ptr();
                prov.displayData.description = desc.as_mut_ptr();
                prov.flags = FWPM_PROVIDER_FLAG_PERSISTENT;
                let st = FwpmProviderAdd0(self.engine, &prov, std::ptr::null_mut());
                if st != ERROR_SUCCESS {
                    return Err(format!("FwpmProviderAdd0 failed: 0x{:08X}", st));
                }
            }

            // 2. Ensure Sublayer
            let mut existing_sub: *mut FWPM_SUBLAYER0 = std::ptr::null_mut();
            if FwpmSubLayerGetByKey0(self.engine, &SUBLAYER_GUID, &mut existing_sub)
                == ERROR_SUCCESS
            {
                if !existing_sub.is_null() {
                    FwpmFreeMemory0(&mut existing_sub as *mut _ as *mut *mut std::ffi::c_void);
                }
            } else {
                let mut name = to_wide("Control Sublayer");
                let mut desc = to_wide("High-priority lockout enforcement sublayer");
                let mut sub: FWPM_SUBLAYER0 = std::mem::zeroed();
                sub.subLayerKey = SUBLAYER_GUID;
                sub.displayData.name = name.as_mut_ptr();
                sub.displayData.description = desc.as_mut_ptr();
                sub.providerKey = &PROVIDER_GUID as *const GUID as *mut GUID;
                sub.flags = FWPM_SUBLAYER_FLAG_PERSISTENT;
                sub.weight = 0xFFFF;
                let st = FwpmSubLayerAdd0(self.engine, &sub, std::ptr::null_mut());
                if st != ERROR_SUCCESS {
                    return Err(format!("FwpmSubLayerAdd0 failed: 0x{:08X}", st));
                }
            }
        }
        Ok(())
    }

    /// Replace all filters owned by `SUBLAYER_GUID` inside a single atomic WFP transaction.
    pub fn sync_filters(
        &self,
        block_doh: bool,
        blocked_ipv4s: &BTreeSet<Ipv4Addr>,
        persistent: bool,
    ) -> Result<usize, String> {
        unsafe {
            let st = FwpmTransactionBegin0(self.engine, 0);
            if st != ERROR_SUCCESS {
                return Err(format!("FwpmTransactionBegin0 failed: 0x{:08X}", st));
            }

            let res = (|| -> Result<usize, String> {
                self.delete_all_owned_filters_in_tx()?;
                let mut count = 0usize;

                if block_doh {
                    // Block outbound DNS-over-TLS (port 853)
                    self.add_port_block_filter("Control Block DoT 853", 853, persistent)?;
                    count += 1;

                    // Block known public DoH IPv4 resolvers on port 443
                    for &ip in PUBLIC_DOH_IPV4S {
                        self.add_ipv4_port_block_filter(
                            &format!("Control Block DoH {}", ip),
                            ip,
                            443,
                            persistent,
                        )?;
                        count += 1;
                    }
                }

                for &ip in blocked_ipv4s {
                    if is_protected_ipv4(ip) {
                        continue;
                    }
                    self.add_ipv4_block_filter(
                        &format!("Control Block IP {}", ip),
                        ip,
                        persistent,
                    )?;
                    count += 1;
                }

                Ok(count)
            })();

            match res {
                Ok(n) => {
                    let commit = FwpmTransactionCommit0(self.engine);
                    if commit != ERROR_SUCCESS {
                        let _ = FwpmTransactionAbort0(self.engine);
                        return Err(format!("FwpmTransactionCommit0 failed: 0x{:08X}", commit));
                    }
                    Ok(n)
                }
                Err(e) => {
                    let _ = FwpmTransactionAbort0(self.engine);
                    Err(e)
                }
            }
        }
    }

    pub fn clear_all_filters(&self) -> Result<(), String> {
        self.sync_filters(false, &BTreeSet::new(), false)?;
        Ok(())
    }

    unsafe fn delete_all_owned_filters_in_tx(&self) -> Result<(), String> {
        let mut template: FWPM_FILTER_ENUM_TEMPLATE0 = std::mem::zeroed();
        template.providerKey = &PROVIDER_GUID as *const GUID as *mut GUID;
        template.layerKey = FWPM_LAYER_ALE_AUTH_CONNECT_V4;

        let mut enum_handle: HANDLE = std::ptr::null_mut();
        let st = FwpmFilterCreateEnumHandle0(self.engine, &template, &mut enum_handle);
        if st != ERROR_SUCCESS {
            return Err(format!("FwpmFilterCreateEnumHandle0 failed: 0x{:08X}", st));
        }

        loop {
            let mut entries: *mut *mut FWPM_FILTER0 = std::ptr::null_mut();
            let mut num_returned: u32 = 0;
            let est = FwpmFilterEnum0(self.engine, enum_handle, 128, &mut entries, &mut num_returned);
            if est != ERROR_SUCCESS || num_returned == 0 || entries.is_null() {
                break;
            }
            for i in 0..num_returned as usize {
                let filter_ptr = *entries.add(i);
                if !filter_ptr.is_null() {
                    let key = (*filter_ptr).filterKey;
                    let _ = FwpmFilterDeleteByKey0(self.engine, &key);
                }
            }
            FwpmFreeMemory0(&mut entries as *mut _ as *mut *mut std::ffi::c_void);
            if num_returned < 128 {
                break;
            }
        }

        let _ = FwpmFilterDestroyEnumHandle0(self.engine, enum_handle);
        Ok(())
    }

    unsafe fn add_port_block_filter(
        &self,
        label: &str,
        port: u16,
        persistent: bool,
    ) -> Result<(), String> {
        let mut name = to_wide(label);
        let mut cond: FWPM_FILTER_CONDITION0 = std::mem::zeroed();
        cond.fieldKey = FWPM_CONDITION_IP_REMOTE_PORT;
        cond.matchType = FWP_MATCH_EQUAL;
        cond.conditionValue = FWP_CONDITION_VALUE0 {
            r#type: FWP_UINT16,
            Anonymous: std::mem::zeroed(),
        };
        cond.conditionValue.Anonymous.uint16 = port;

        let mut filter: FWPM_FILTER0 = std::mem::zeroed();
        filter.displayData.name = name.as_mut_ptr();
        filter.providerKey = &PROVIDER_GUID as *const GUID as *mut GUID;
        filter.layerKey = FWPM_LAYER_ALE_AUTH_CONNECT_V4;
        filter.subLayerKey = SUBLAYER_GUID;
        filter.action.r#type = FWP_ACTION_BLOCK;
        filter.flags = if persistent { FWPM_FILTER_FLAG_PERSISTENT } else { 0 };
        filter.numFilterConditions = 1;
        filter.filterCondition = &mut cond;

        let mut filter_id: u64 = 0;
        let st = FwpmFilterAdd0(self.engine, &filter, std::ptr::null_mut(), &mut filter_id);
        if st != ERROR_SUCCESS {
            return Err(format!("FwpmFilterAdd0(port {}) failed: 0x{:08X}", port, st));
        }
        Ok(())
    }

    unsafe fn add_ipv4_block_filter(
        &self,
        label: &str,
        ip: Ipv4Addr,
        persistent: bool,
    ) -> Result<(), String> {
        let mut name = to_wide(label);
        let mut addr_mask = FWP_V4_ADDR_AND_MASK {
            addr: u32::from(ip),
            mask: 0xFFFF_FFFF,
        };
        let mut cond: FWPM_FILTER_CONDITION0 = std::mem::zeroed();
        cond.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
        cond.matchType = FWP_MATCH_EQUAL;
        cond.conditionValue = FWP_CONDITION_VALUE0 {
            r#type: FWP_V4_ADDR_MASK,
            Anonymous: std::mem::zeroed(),
        };
        cond.conditionValue.Anonymous.v4AddrMask = &mut addr_mask;

        let mut filter: FWPM_FILTER0 = std::mem::zeroed();
        filter.displayData.name = name.as_mut_ptr();
        filter.providerKey = &PROVIDER_GUID as *const GUID as *mut GUID;
        filter.layerKey = FWPM_LAYER_ALE_AUTH_CONNECT_V4;
        filter.subLayerKey = SUBLAYER_GUID;
        filter.action.r#type = FWP_ACTION_BLOCK;
        filter.flags = if persistent { FWPM_FILTER_FLAG_PERSISTENT } else { 0 };
        filter.numFilterConditions = 1;
        filter.filterCondition = &mut cond;

        let mut filter_id: u64 = 0;
        let st = FwpmFilterAdd0(self.engine, &filter, std::ptr::null_mut(), &mut filter_id);
        if st != ERROR_SUCCESS {
            return Err(format!("FwpmFilterAdd0(ip {}) failed: 0x{:08X}", ip, st));
        }
        Ok(())
    }

    unsafe fn add_ipv4_port_block_filter(
        &self,
        label: &str,
        ip: Ipv4Addr,
        port: u16,
        persistent: bool,
    ) -> Result<(), String> {
        let mut name = to_wide(label);
        let mut addr_mask = FWP_V4_ADDR_AND_MASK {
            addr: u32::from(ip),
            mask: 0xFFFF_FFFF,
        };

        let mut conds: [FWPM_FILTER_CONDITION0; 2] = std::mem::zeroed();
        conds[0].fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
        conds[0].matchType = FWP_MATCH_EQUAL;
        conds[0].conditionValue.r#type = FWP_V4_ADDR_MASK;
        conds[0].conditionValue.Anonymous.v4AddrMask = &mut addr_mask;

        conds[1].fieldKey = FWPM_CONDITION_IP_REMOTE_PORT;
        conds[1].matchType = FWP_MATCH_EQUAL;
        conds[1].conditionValue.r#type = FWP_UINT16;
        conds[1].conditionValue.Anonymous.uint16 = port;

        let mut filter: FWPM_FILTER0 = std::mem::zeroed();
        filter.displayData.name = name.as_mut_ptr();
        filter.providerKey = &PROVIDER_GUID as *const GUID as *mut GUID;
        filter.layerKey = FWPM_LAYER_ALE_AUTH_CONNECT_V4;
        filter.subLayerKey = SUBLAYER_GUID;
        filter.action.r#type = FWP_ACTION_BLOCK;
        filter.flags = if persistent { FWPM_FILTER_FLAG_PERSISTENT } else { 0 };
        filter.numFilterConditions = 2;
        filter.filterCondition = conds.as_mut_ptr();

        let mut filter_id: u64 = 0;
        let st = FwpmFilterAdd0(self.engine, &filter, std::ptr::null_mut(), &mut filter_id);
        if st != ERROR_SUCCESS {
            return Err(format!(
                "FwpmFilterAdd0({}:{}) failed: 0x{:08X}",
                ip, port, st
            ));
        }
        Ok(())
    }
}

impl Drop for WfpController {
    fn drop(&mut self) {
        if !self.engine.is_null() {
            unsafe {
                let _ = FwpmEngineClose0(self.engine);
            }
        }
    }
}
