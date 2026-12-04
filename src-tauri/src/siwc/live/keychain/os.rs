//! Exact SecItem calls only. No legacy store, wildcard enumeration, upsert or raw-reference import.
use super::*;
use core_foundation::{
    base::{CFType, TCFType},
    boolean::CFBoolean,
    data::CFData,
    dictionary::CFDictionary,
    string::{CFString, CFStringRef},
};
use security_framework_sys::{
    access_control::kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
    item::*,
    keychain_item::{SecItemAdd, SecItemCopyMatching, SecItemDelete, SecItemUpdate},
};
pub(super) struct SystemApi;
unsafe fn string(s: CFStringRef) -> CFString {
    unsafe { CFString::wrap_under_get_rule(s) }
}
unsafe fn pair(k: CFStringRef, v: CFType) -> (CFString, CFType) {
    (unsafe { string(k) }, v)
}
#[link(name = "Security", kind = "framework")]
unsafe extern "C" {
    static kSecValuePersistentRef: CFStringRef;
    static kSecUseAuthenticationUIFail: CFStringRef;
    static kSecAttrAccessible: CFStringRef;
}
fn query(scope: &Scope) -> Vec<(CFString, CFType)> {
    unsafe {
        vec![
            pair(kSecClass, string(kSecClassGenericPassword).into_CFType()),
            pair(kSecAttrService, CFString::new(SERVICE).into_CFType()),
            pair(kSecAttrAccount, CFString::new(ACCOUNT).into_CFType()),
            pair(
                kSecAttrAccessGroup,
                CFString::new(&scope.group).into_CFType(),
            ),
            pair(
                kSecUseDataProtectionKeychain,
                CFBoolean::true_value().into_CFType(),
            ),
            pair(
                kSecAttrSynchronizable,
                CFBoolean::false_value().into_CFType(),
            ),
            pair(
                kSecUseAuthenticationUI,
                string(kSecUseAuthenticationUIFail).into_CFType(),
            ),
        ]
    }
}
fn returns(q: &mut Vec<(CFString, CFType)>) {
    unsafe {
        q.push(pair(kSecReturnData, CFBoolean::true_value().into_CFType()));
        q.push(pair(
            kSecReturnAttributes,
            CFBoolean::true_value().into_CFType(),
        ));
        q.push(pair(
            kSecReturnPersistentRef,
            CFBoolean::true_value().into_CFType(),
        ));
    }
}
unsafe fn entry(raw: core_foundation::base::CFTypeRef) -> Result<Entry> {
    if raw.is_null() {
        return Err(Error::Storage);
    }
    let v = unsafe { CFType::wrap_under_create_rule(raw) };
    let dict = v.downcast::<CFDictionary>().ok_or(Error::Storage)?;
    let get = |k: CFStringRef| {
        dict.find(unsafe { string(k) }.as_CFTypeRef())
            .map(|v| unsafe { CFType::wrap_under_get_rule(*v) })
            .ok_or(Error::Storage)
    };
    let text = |v: CFType| {
        v.downcast::<CFString>()
            .map(|s| s.to_string())
            .ok_or(Error::Storage)
    };
    let bytes = get(unsafe { kSecValueData })?
        .downcast::<CFData>()
        .ok_or(Error::Storage)?;
    let reference = get(unsafe { kSecValuePersistentRef })?
        .downcast::<CFData>()
        .ok_or(Error::Storage)?;
    if bytes.len() > 1_048_576 || reference.is_empty() || reference.len() > 4096 {
        return Err(Error::Storage);
    }
    Ok(Entry {
        service: text(get(unsafe { kSecAttrService })?)?,
        account: text(get(unsafe { kSecAttrAccount })?)?,
        group: text(get(unsafe { kSecAttrAccessGroup })?)?,
        generic: text(get(unsafe { kSecClass })?)?
            == unsafe { string(kSecClassGenericPassword) }.to_string(),
        accessible: text(get(unsafe { kSecAttrAccessible })?)?
            == unsafe { string(kSecAttrAccessibleWhenUnlockedThisDeviceOnly) }.to_string(),
        synchronizable: get(unsafe { kSecAttrSynchronizable })?
            .downcast::<CFBoolean>()
            .map(bool::from)
            .ok_or(Error::Storage)?,
        reference: Zeroizing::new(reference.bytes().to_vec()),
        bytes: Zeroizing::new(bytes.bytes().to_vec()),
    })
}
impl Api for SystemApi {
    fn read(&mut self, scope: &Scope) -> Result<Option<Entry>> {
        let mut q = query(scope);
        returns(&mut q);
        let q = CFDictionary::from_CFType_pairs(&q);
        let mut raw = std::ptr::null();
        let status = unsafe { SecItemCopyMatching(q.as_concrete_TypeRef(), &mut raw) };
        if status == -25300 {
            return Ok(None);
        }
        if status != 0 {
            return Err(Error::Storage);
        }
        unsafe { entry(raw).map(Some) }
    }
    fn create(&mut self, scope: &Scope, bytes: &[u8]) -> Result<Entry> {
        let mut q = query(scope);
        returns(&mut q);
        unsafe {
            q.push(pair(
                kSecValueData,
                CFData::from_buffer(bytes).into_CFType(),
            ));
            q.push(pair(
                kSecAttrAccessible,
                string(kSecAttrAccessibleWhenUnlockedThisDeviceOnly).into_CFType(),
            ));
        }
        let q = CFDictionary::from_CFType_pairs(&q);
        let mut raw = std::ptr::null();
        // Duplicate add is an error, never an update or adoption.
        if unsafe { SecItemAdd(q.as_concrete_TypeRef(), &mut raw) } != 0 {
            return Err(Error::Storage);
        }
        unsafe { entry(raw) }
    }
    fn replace(&mut self, scope: &Scope, reference: &[u8], bytes: &[u8]) -> Result<()> {
        let mut q = query(scope);
        unsafe {
            q.push(pair(
                kSecValuePersistentRef,
                CFData::from_buffer(reference).into_CFType(),
            ));
        }
        let q = CFDictionary::from_CFType_pairs(&q);
        let a = unsafe {
            CFDictionary::from_CFType_pairs(&[pair(
                kSecValueData,
                CFData::from_buffer(bytes).into_CFType(),
            )])
        };
        if unsafe { SecItemUpdate(q.as_concrete_TypeRef(), a.as_concrete_TypeRef()) } != 0 {
            return Err(Error::Storage);
        }
        Ok(())
    }
    fn delete(&mut self, scope: &Scope, reference: &[u8]) -> Result<()> {
        let mut q = query(scope);
        unsafe {
            q.push(pair(
                kSecValuePersistentRef,
                CFData::from_buffer(reference).into_CFType(),
            ));
        }
        let q = CFDictionary::from_CFType_pairs(&q);
        if unsafe { SecItemDelete(q.as_concrete_TypeRef()) } != 0 {
            return Err(Error::Storage);
        }
        Ok(())
    }
}
