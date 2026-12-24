use crate::models::InputDeviceInfo;
use crate::win32::from_wide_slice;
use windows_sys::Win32::UI::Input::{
    GetRawInputDeviceInfoW, GetRawInputDeviceList, RAWINPUTDEVICELIST, RIDI_DEVICEINFO,
    RIDI_DEVICENAME, RID_DEVICE_INFO, RIM_TYPEKEYBOARD,
};

/// Enumerates all physical and virtual keyboard devices currently registered with Windows Raw Input.
/// Helpful for spotting unexpected USB HID injectors (BadUSB), virtual keyboard drivers, or hardware dongles.
pub fn enumerate_keyboard_devices() -> Vec<InputDeviceInfo> {
    let mut devices = Vec::new();

    unsafe {
        let mut num_devices = 0u32;
        let elem_size = std::mem::size_of::<RAWINPUTDEVICELIST>() as u32;
        if GetRawInputDeviceList(std::ptr::null_mut(), &mut num_devices, elem_size) != 0
            || num_devices == 0
        {
            return devices;
        }

        let mut list: Vec<RAWINPUTDEVICELIST> = vec![std::mem::zeroed(); num_devices as usize];
        let count = GetRawInputDeviceList(list.as_mut_ptr(), &mut num_devices, elem_size);
        if count == u32::MAX {
            return devices;
        }

        for entry in &list[..count as usize] {
            if entry.dwType != RIM_TYPEKEYBOARD {
                continue;
            }

            // 1. Get device interface path
            let mut name_chars = 0u32;
            GetRawInputDeviceInfoW(
                entry.hDevice,
                RIDI_DEVICENAME,
                std::ptr::null_mut(),
                &mut name_chars,
            );
            let device_path = if name_chars > 0 && name_chars < 2048 {
                let mut buf = vec![0u16; name_chars as usize + 1];
                let res = GetRawInputDeviceInfoW(
                    entry.hDevice,
                    RIDI_DEVICENAME,
                    buf.as_mut_ptr() as *mut _,
                    &mut name_chars,
                );
                if res != u32::MAX {
                    from_wide_slice(&buf)
                } else {
                    String::new()
                }
            } else {
                String::new()
            };

            // 2. Get keyboard capabilities
            let mut info: RID_DEVICE_INFO = std::mem::zeroed();
            info.cbSize = std::mem::size_of::<RID_DEVICE_INFO>() as u32;
            let mut info_size = info.cbSize;
            let mut key_count = 0u32;
            let mut function_key_count = 0u32;
            if GetRawInputDeviceInfoW(
                entry.hDevice,
                RIDI_DEVICEINFO,
                &mut info as *mut _ as *mut _,
                &mut info_size,
            ) != u32::MAX
            {
                let kb = info.Anonymous.keyboard;
                key_count = kb.dwNumberOfKeysTotal;
                function_key_count = kb.dwNumberOfFunctionKeys;
            }

            let parsed = parse_keyboard_device_path(&device_path, key_count, function_key_count);
            devices.push(parsed);
        }
    }

    devices.sort_by(|a, b| {
        a.is_virtual_or_rdp
            .cmp(&b.is_virtual_or_rdp)
            .then_with(|| a.friendly_name.cmp(&b.friendly_name))
    });
    devices
}

fn parse_keyboard_device_path(
    path: &str,
    key_count: u32,
    function_key_count: u32,
) -> InputDeviceInfo {
    let upper = path.to_ascii_uppercase();
    let vendor_id = extract_hex_tag(&upper, "VID_").unwrap_or_default();
    let product_id = extract_hex_tag(&upper, "PID_").unwrap_or_default();

    let is_rdp = upper.contains("RDP_KBD") || upper.contains("ROOT#RDP_KBD");
    let is_virtual = is_rdp
        || upper.contains("ROOT#")
        || upper.contains("SWD#")
        || upper.contains("VHID")
        || upper.contains("VIRTUAL");

    let bus_type = if is_rdp {
        "Remote Desktop (RDP)".to_string()
    } else if upper.contains("HID#") && !vendor_id.is_empty() {
        "USB / HID".to_string()
    } else if upper.contains("BTHENUM") || upper.contains("BTHLE") {
        "Bluetooth HID".to_string()
    } else if upper.contains("ACPI#") {
        "Internal PS/2 / ACPI".to_string()
    } else if is_virtual {
        "Virtual / Software".to_string()
    } else {
        "HID".to_string()
    };

    let vendor_label = known_vendor_name(&vendor_id);
    let friendly_name = if is_rdp {
        "Microsoft Remote Desktop Keyboard".to_string()
    } else if let Some(v) = vendor_label {
        format!("{} Keyboard (PID {})", v, product_id)
    } else if !vendor_id.is_empty() {
        format!("HID Keyboard (VID {} · PID {})", vendor_id, product_id)
    } else if upper.contains("ACPI#") {
        "Built-in Laptop / PS/2 Keyboard".to_string()
    } else if is_virtual {
        "Virtual Keyboard Device".to_string()
    } else {
        "Standard HID Keyboard".to_string()
    };

    let note = if is_rdp {
        "Built-in Windows Remote Desktop virtual keyboard interface (standard on Windows).".to_string()
    } else if is_virtual {
        "Software/virtual keyboard endpoint (common for gaming peripherals, remote tools, or macros).".to_string()
    } else if !vendor_id.is_empty() {
        format!(
            "Physical {} keyboard endpoint ({} keys, {} function keys).",
            bus_type, key_count, function_key_count
        )
    } else {
        format!("Registered Windows keyboard interface ({} keys).", key_count)
    };

    InputDeviceInfo {
        device_path: path.to_string(),
        friendly_name,
        vendor_id,
        product_id,
        bus_type,
        key_count,
        function_key_count,
        is_virtual_or_rdp: is_virtual,
        note,
    }
}

fn extract_hex_tag(upper: &str, tag: &str) -> Option<String> {
    let idx = upper.find(tag)?;
    let rest = &upper[idx + tag.len()..];
    let code: String = rest
        .chars()
        .take(4)
        .take_while(|c| c.is_ascii_hexdigit())
        .collect();
    if code.len() == 4 {
        Some(code)
    } else {
        None
    }
}

fn known_vendor_name(vid: &str) -> Option<&'static str> {
    match vid {
        "046D" => Some("Logitech"),
        "1532" => Some("Razer"),
        "1B1C" => Some("Corsair"),
        "1038" => Some("SteelSeries"),
        "045E" => Some("Microsoft"),
        "05AC" => Some("Apple"),
        "04F2" => Some("Chicony"),
        "0B05" => Some("ASUS"),
        "320F" | "0C45" => Some("Microdia / Keychron"),
        "3434" => Some("Keychron"),
        "0951" | "03F0" => Some("HyperX / HP"),
        "413C" => Some("Dell"),
        "17EF" => Some("Lenovo"),
        "258A" | "2516" => Some("Cooler Master / Sino Wealth"),
        "31E3" => Some("Wooting"),
        "04D9" => Some("Holtek / Mechanical"),
        "1462" => Some("MSI"),
        "28DE" => Some("Valve"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_usb_hid_vendor_and_product_ids() {
        let info = parse_keyboard_device_path(
            r"\\?\HID#VID_046D&PID_C539&MI_00#7&1234&0&0000#{884b96c3-56ef-11d1-bc8c-00a0c91405dd}",
            104,
            12,
        );
        assert_eq!(info.vendor_id, "046D");
        assert_eq!(info.product_id, "C539");
        assert!(info.friendly_name.contains("Logitech"));
        assert!(!info.is_virtual_or_rdp);
    }

    #[test]
    fn enumerates_system_keyboard_devices_without_panicking() {
        let _devices = enumerate_keyboard_devices();
    }
}
