use super::{Device, LogEvent};
use std::collections::HashMap;
use windows_sys::core::GUID;
use windows_sys::Win32::Devices::DeviceAndDriverInstallation::{
    CM_Get_Device_IDW, CM_Get_DevNode_Status, CM_Get_Parent, SetupDiDestroyDeviceInfoList,
    SetupDiEnumDeviceInfo, SetupDiGetClassDevsW, SetupDiGetDeviceInstanceIdW,
    SetupDiGetDeviceRegistryPropertyW, HDEVINFO, SP_DEVINFO_DATA, DIGCF_PRESENT,
};
use windows_sys::Win32::System::EventLog::{
    EvtClose, EvtNext, EvtQuery, EvtRender, EvtQueryChannelPath, EvtQueryReverseDirection,
    EvtRenderEventXml, EVT_HANDLE,
};

const GUID_DEVCLASS_HIDCLASS: GUID = GUID {
    data1: 0x745a17a0,
    data2: 0x74d3,
    data3: 0x11d0,
    data4: [0xb6, 0xfe, 0x00, 0xa0, 0xc9, 0x0f, 0x57, 0xda],
};
const GUID_DEVCLASS_USB: GUID = GUID {
    data1: 0x36fc9e60,
    data2: 0xc465,
    data3: 0x11cf,
    data4: [0x80, 0x56, 0x44, 0x55, 0x53, 0x54, 0x00, 0x00],
};
const GUID_DEVCLASS_KEYBOARD: GUID = GUID {
    data1: 0x4d36e96b,
    data2: 0xe325,
    data3: 0x11ce,
    data4: [0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18],
};
const SPDRP_DEVICEDESC_LOCAL: u32 = 0;
const SPDRP_HARDWAREID_LOCAL: u32 = 1;
const SPDRP_SERVICE_LOCAL: u32 = 4;
const SPDRP_CLASS_LOCAL: u32 = 7;
const SPDRP_MFG_LOCAL: u32 = 11;
const SPDRP_FRIENDLYNAME_LOCAL: u32 = 12;
const SPDRP_LOCATION_INFORMATION_LOCAL: u32 = 13;

fn utf16_string(value: &[u16]) -> String {
    let end = value.iter().position(|unit| *unit == 0).unwrap_or(value.len());
    String::from_utf16_lossy(&value[..end]).trim().to_string()
}

unsafe fn device_property(set: HDEVINFO, info: &SP_DEVINFO_DATA, property: u32) -> Vec<String> {
    let mut buffer = vec![0u8; 8192];
    let mut data_type = 0u32;
    let mut required = 0u32;
    if SetupDiGetDeviceRegistryPropertyW(
        set,
        info,
        property,
        &mut data_type,
        buffer.as_mut_ptr(),
        buffer.len() as u32,
        &mut required,
    ) == 0 {
        return Vec::new();
    }
    let byte_len = (required as usize).min(buffer.len()) & !1;
    let units = buffer[..byte_len]
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect::<Vec<_>>();
    units
        .split(|unit| *unit == 0)
        .filter(|part| !part.is_empty())
        .map(|part| String::from_utf16_lossy(part).trim().to_string())
        .filter(|value| !value.is_empty())
        .collect()
}

unsafe fn device_instance_id(set: HDEVINFO, info: &SP_DEVINFO_DATA) -> Option<String> {
    let mut buffer = vec![0u16; 512];
    let mut required = 0u32;
    if SetupDiGetDeviceInstanceIdW(
        set,
        info,
        buffer.as_mut_ptr(),
        buffer.len() as u32,
        &mut required,
    ) == 0 {
        return None;
    }
    let value = utf16_string(&buffer);
    if value.is_empty() { None } else { Some(value) }
}

unsafe fn parent_instance_id(dev_inst: u32) -> Option<String> {
    let mut parent = 0u32;
    if CM_Get_Parent(&mut parent, dev_inst, 0) != 0 {
        return None;
    }
    let mut buffer = vec![0u16; 512];
    if CM_Get_Device_IDW(parent, buffer.as_mut_ptr(), buffer.len() as u32, 0) != 0 {
        return None;
    }
    let value = utf16_string(&buffer);
    if value.is_empty() { None } else { Some(value) }
}

fn id_part(instance_id: &str, marker: &str) -> Option<String> {
    let upper = instance_id.to_ascii_uppercase();
    let start = upper.find(marker)? + marker.len();
    Some(instance_id.get(start..start + 4)?.to_ascii_uppercase())
}

fn power_saving(instance_id: &str) -> Option<bool> {
    use winreg::enums::HKEY_LOCAL_MACHINE;
    use winreg::RegKey;
    let path = format!("SYSTEM\\CurrentControlSet\\Enum\\{}\\Device Parameters", instance_id);
    let key = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey(path).ok()?;
    let selective = key.get_value::<u32, _>("SelectiveSuspendEnabled").ok();
    let enhanced = key.get_value::<u32, _>("EnhancedPowerManagementEnabled").ok();
    let idle_irp = key.get_value::<u32, _>("AllowIdleIrpInD3").ok();
    let values = [selective, enhanced, idle_irp].into_iter().flatten().collect::<Vec<_>>();
    if values.is_empty() { None } else { Some(values.iter().any(|value| *value != 0)) }
}

unsafe fn enumerate_class(guid: &GUID, output: &mut HashMap<String, Device>) -> Result<(), String> {
    let set = SetupDiGetClassDevsW(guid, std::ptr::null(), std::ptr::null_mut(), DIGCF_PRESENT);
    if set == -1 {
        return Err("Windows не смогла открыть список PnP-устройств через SetupAPI.".to_string());
    }
    let mut index = 0u32;
    loop {
        let mut info = SP_DEVINFO_DATA::default();
        info.cbSize = std::mem::size_of::<SP_DEVINFO_DATA>() as u32;
        if SetupDiEnumDeviceInfo(set, index, &mut info) == 0 {
            break;
        }
        index = index.saturating_add(1);
        let Some(instance_id) = device_instance_id(set, &info) else {
            continue;
        };
        if output.contains_key(&instance_id) {
            continue;
        }
        let name = device_property(set, &info, SPDRP_FRIENDLYNAME_LOCAL)
            .into_iter()
            .next()
            .or_else(|| device_property(set, &info, SPDRP_DEVICEDESC_LOCAL).into_iter().next())
            .unwrap_or_else(|| instance_id.clone());
        let manufacturer = device_property(set, &info, SPDRP_MFG_LOCAL).into_iter().next().unwrap_or_default();
        let class = device_property(set, &info, SPDRP_CLASS_LOCAL).into_iter().next().unwrap_or_default();
        let service = device_property(set, &info, SPDRP_SERVICE_LOCAL).into_iter().next();
        let hardware_ids = device_property(set, &info, SPDRP_HARDWAREID_LOCAL).join(" ");
        let location = device_property(set, &info, SPDRP_LOCATION_INFORMATION_LOCAL).into_iter().next();
        let parent_instance_id = parent_instance_id(info.DevInst);
        let mut node_status = 0u32;
        let mut problem_code = 0u32;
        if CM_Get_DevNode_Status(&mut node_status, &mut problem_code, info.DevInst, 0) != 0 {
            problem_code = 0;
        }
        let lower_name = name.to_lowercase();
        let lower_class = class.to_lowercase();
        let lower_service = service.as_deref().unwrap_or_default().to_lowercase();
        let lower_hardware = hardware_ids.to_lowercase();
        let is_keyboard = lower_class == "keyboard"
            || lower_name.contains("keyboard")
            || lower_name.contains("клавиат")
            || lower_service.contains("kbd")
            || lower_hardware.contains("hid_device_system_keyboard")
            || lower_hardware.contains("hid_device_up:0001_u:0006");
        let is_focus = lower_name.contains("a4tech")
            || lower_name.contains("kr-3")
            || lower_name.contains("kr3")
            || lower_name.contains("usb input device")
            || manufacturer.to_lowercase().contains("a4tech");
        let is_usb = instance_id.to_uppercase().starts_with("USB\\")
            || lower_class == "usb"
            || parent_instance_id.as_deref().map(|value| value.to_uppercase().starts_with("USB\\")).unwrap_or(false);
        let is_hub = is_usb
            && (lower_name.contains("hub")
                || lower_name.contains("root")
                || lower_name.contains("концентратор")
                || lower_service.starts_with("usbhub"));
        let is_controller = lower_name.contains("host controller")
            || lower_name.contains("usb controller")
            || lower_name.contains("xhci")
            || lower_name.contains("ehci")
            || lower_name.contains("ohci")
            || lower_name.contains("контроллер usb");
        let status = match problem_code {
            43 => "Code 43",
            22 => "Отключено",
            0 => "OK",
            _ => "Ошибка",
        }.to_string();
        output.insert(instance_id.clone(), Device {
            instance_id: instance_id.clone(),
            name,
            manufacturer,
            class,
            status,
            problem_code,
            present: true,
            parent_instance_id,
            location,
            driver_version: None,
            service,
            vid: id_part(&instance_id, "VID_"),
            pid: id_part(&instance_id, "PID_"),
            is_usb,
            is_keyboard,
            is_focus,
            is_hub,
            is_controller,
            power_saving: if is_keyboard || is_focus || is_hub { power_saving(&instance_id) } else { None },
        });
    }
    SetupDiDestroyDeviceInfoList(set);
    Ok(())
}

pub(super) fn collect_devices() -> Result<Vec<Device>, String> {
    let mut output = HashMap::<String, Device>::new();
    unsafe {
        enumerate_class(&GUID_DEVCLASS_HIDCLASS, &mut output)?;
        enumerate_class(&GUID_DEVCLASS_USB, &mut output)?;
        enumerate_class(&GUID_DEVCLASS_KEYBOARD, &mut output)?;
    }
    let mut devices = output.into_values().collect::<Vec<_>>();
    devices.sort_by_key(|device| {
        if device.is_focus { 0 }
        else if device.is_keyboard { 1 }
        else if device.problem_code > 0 { 2 }
        else if device.is_hub { 3 }
        else { 4 }
    });
    Ok(devices)
}

fn xml_unescape(value: &str) -> String {
    value
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&#xD;", "\r")
        .replace("&#xA;", "\n")
        .replace("&amp;", "&")
}

fn xml_text(value: &str) -> String {
    let mut output = String::new();
    let mut inside = false;
    for character in value.chars() {
        match character {
            '<' => inside = true,
            '>' => inside = false,
            _ if !inside => output.push(character),
            _ => {}
        }
    }
    xml_unescape(output.trim())
}

fn xml_element(xml: &str, tag: &str) -> Option<String> {
    let marker = format!("<{tag}");
    let start = xml.find(&marker)?;
    let open_end = xml[start..].find('>')? + start + 1;
    let close = format!("</{tag}>");
    let end = xml[open_end..].find(&close)? + open_end;
    Some(xml_text(&xml[open_end..end]))
}

fn xml_attribute(xml: &str, tag: &str, attribute: &str) -> Option<String> {
    let marker = format!("<{tag}");
    let start = xml.find(&marker)?;
    let end = xml[start..].find('>')? + start;
    let segment = &xml[start..end];
    let key = format!("{attribute}=\"");
    let value_start = segment.find(&key)? + key.len();
    let value_end = segment[value_start..].find('"')? + value_start;
    Some(xml_unescape(&segment[value_start..value_end]))
}

fn xml_data_values(xml: &str) -> Vec<String> {
    let mut values = Vec::new();
    let mut cursor = 0usize;
    while let Some(relative) = xml[cursor..].find("<Data") {
        let start = cursor + relative;
        let Some(open_relative) = xml[start..].find('>') else { break; };
        let open_end = start + open_relative + 1;
        let Some(close_relative) = xml[open_end..].find("</Data>") else { break; };
        let close = open_end + close_relative;
        let value = xml_text(&xml[open_end..close]);
        if !value.is_empty() {
            values.push(value);
        }
        cursor = close + "</Data>".len();
        if cursor >= xml.len() {
            break;
        }
    }
    values
}

fn event_instance_id(message: &str) -> Option<String> {
    let upper = message.to_uppercase();
    let start = upper.find("USB\\").or_else(|| upper.find("HID\\"))?;
    let rest = &message[start..];
    let end = rest.find(|character: char| {
        character.is_whitespace() || matches!(character, ',' | ';' | ')' | ']' | '>' | '"' | '\'')
    }).unwrap_or(rest.len());
    let value = rest[..end].trim_matches(|character: char| matches!(character, '.' | ':'));
    if value.is_empty() { None } else { Some(value.to_string()) }
}

fn parse_event(xml: &str) -> Option<LogEvent> {
    let source = xml_attribute(xml, "Provider", "Name").unwrap_or_default();
    let event_id = xml_element(xml, "EventID").and_then(|value| value.parse::<u32>().ok());
    let record_id = xml_element(xml, "EventRecordID").and_then(|value| value.parse::<u64>().ok());
    let level_number = xml_element(xml, "Level").and_then(|value| value.parse::<u32>().ok()).unwrap_or(4);
    let timestamp = xml_attribute(xml, "TimeCreated", "SystemTime").unwrap_or_default();
    let message = xml_element(xml, "Message").filter(|value| !value.is_empty()).unwrap_or_else(|| {
        let values = xml_data_values(xml);
        if values.is_empty() { format!("Событие Windows №{}.", event_id.unwrap_or_default()) } else { values.join(" · ") }
    });
    let lower = format!("{source} {message}").to_lowercase();
    if !(lower.contains("usb") || lower.contains("hid") || lower.contains("vid_") || lower.contains("pid_") || lower.contains("kernel-pnp") || lower.contains("driverframeworks")) {
        return None;
    }
    let level = match level_number {
        1 => "Критическая",
        2 => "Ошибка",
        3 => "Предупреждение",
        _ => "Информация",
    }.to_string();
    let category = if lower.contains("descriptor") || lower.contains("дескриптор") {
        "Ошибка дескриптора"
    } else if lower.contains("reset") || lower.contains("сброс") {
        "Сброс USB"
    } else if lower.contains("not started") || lower.contains("failed to start") || lower.contains("не удалось запустить") {
        "Сбой запуска устройства"
    } else if lower.contains("disconnect") || lower.contains("removed") || lower.contains("отключ") {
        "Отключение устройства"
    } else if lower.contains("driverframeworks") {
        "Сбой HID/драйвера"
    } else {
        "Событие USB/PnP"
    }.to_string();
    let instance_id = event_instance_id(&message);
    Some(LogEvent {
        timestamp,
        level,
        source,
        event_id,
        record_id,
        category,
        message,
        instance_id,
    })
}

pub(super) fn collect_events(age_seconds: u64, max_events: usize) -> Result<Vec<LogEvent>, String> {
    let channel = "System".encode_utf16().chain(std::iter::once(0)).collect::<Vec<_>>();
    let query_text = format!("*[System[TimeCreated[timediff(@SystemTime) <= {}]]]", age_seconds.saturating_mul(1000));
    let query = query_text.encode_utf16().chain(std::iter::once(0)).collect::<Vec<_>>();
    unsafe {
        let query_handle = EvtQuery(0, channel.as_ptr(), query.as_ptr(), EvtQueryChannelPath | EvtQueryReverseDirection);
        if query_handle == 0 {
            return Err("Не удалось открыть системный журнал событий Windows.".to_string());
        }
        let mut result = Vec::new();
        while result.len() < max_events {
            let mut handles: [EVT_HANDLE; 16] = [0; 16];
            let mut returned = 0u32;
            let ok = EvtNext(query_handle, handles.len() as u32, handles.as_mut_ptr(), 75, 0, &mut returned);
            if ok == 0 || returned == 0 {
                break;
            }
            for handle in handles.iter().take(returned as usize) {
                if *handle == 0 {
                    continue;
                }
                let mut used = 0u32;
                let mut properties = 0u32;
                EvtRender(0, *handle, EvtRenderEventXml, 0, std::ptr::null_mut(), &mut used, &mut properties);
                if used > 0 && result.len() < max_events {
                    let mut buffer = vec![0u16; (used as usize / 2).saturating_add(1)];
                    let rendered = EvtRender(
                        0,
                        *handle,
                        EvtRenderEventXml,
                        (buffer.len() * 2) as u32,
                        buffer.as_mut_ptr() as *mut std::ffi::c_void,
                        &mut used,
                        &mut properties,
                    );
                    if rendered != 0 {
                        let xml = utf16_string(&buffer);
                        if let Some(event) = parse_event(&xml) {
                            result.push(event);
                        }
                    }
                }
                EvtClose(*handle);
                if result.len() >= max_events {
                    break;
                }
            }
        }
        EvtClose(query_handle);
        result.sort_by(|left, right| left.timestamp.cmp(&right.timestamp));
        Ok(result)
    }
}
