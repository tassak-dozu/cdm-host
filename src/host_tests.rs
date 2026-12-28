use super::*;

#[test]
fn push_timer_never_fires_overflowing_delay_immediately() {
    let mut state = HostState::default();
    let before = Instant::now();
    state.push_timer(i64::MAX, std::ptr::null_mut());
    assert!(state.pop_due_timer(before).is_none());
    if let Some(deadline) = state.next_timer_deadline() {
        assert!(deadline > before);
    }
}

#[test]
fn keys_change_handles_null_pointer_with_large_count() {
    let host = HostObject::new(12);
    let sid = b"s1";
    unsafe {
        host_on_session_keys_change(
            (&*host as *const HostObject).cast_mut().cast(),
            sid.as_ptr().cast(),
            sid.len() as u32,
            false,
            std::ptr::null(),
            u32::MAX,
        );
    }
    let st = host.state.borrow();
    let sess = st.sessions.get(sid.as_slice()).unwrap();
    assert!(sess.keys.is_empty());
    assert!(!sess.has_usable_key);
}

#[test]
fn late_expiration_and_closed_do_not_create_ghost_sessions() {
    let host = HostObject::new(12);
    let sid = b"gone";
    let ptr = (&*host as *const HostObject).cast_mut().cast();
    unsafe {
        host_on_expiration_change(ptr, sid.as_ptr().cast(), sid.len() as u32, 1_900_000_000.0);
        host_on_session_closed(ptr, sid.as_ptr().cast(), sid.len() as u32);
    }
    assert!(host.state.borrow().sessions.is_empty());
}

#[test]
fn decrypted_block_drop_reclaims_attached_buffer() {
    let buf = RustBuffer::try_new(Vec::new(), 32).unwrap();
    let mut blk = RustDecryptedBlock::new();
    unsafe {
        block_set_decrypted_buffer(
            (&mut blk as *mut RustDecryptedBlock).cast(),
            Box::into_raw(buf).cast(),
        );
    }
    drop(blk);
}

#[test]
fn decrypted_block_replaces_existing_buffer_and_ignores_same_ptr() {
    let buf1 = Box::into_raw(RustBuffer::try_new(Vec::new(), 16).unwrap()).cast();
    let buf2 = Box::into_raw(RustBuffer::try_new(Vec::new(), 32).unwrap()).cast();
    let mut blk = RustDecryptedBlock::new();
    let blk_ptr = (&mut blk as *mut RustDecryptedBlock).cast();
    unsafe {
        block_set_decrypted_buffer(blk_ptr, buf1);
        // Re-setting the exact same pointer must not double-free.
        block_set_decrypted_buffer(blk_ptr, buf1);
        assert_eq!(blk.buffer, buf1);
        // Replacing with a distinct buffer drops `buf1` without leaking.
        block_set_decrypted_buffer(blk_ptr, buf2);
        assert_eq!(blk.buffer, buf2);
    }
    let reclaimed = blk.take_buffer().unwrap();
    assert_eq!(reclaimed.data.len(), 32);
}

#[test]
fn rust_buffer_grows_geometrically() {
    let buf = RustBuffer::try_new(Vec::new(), 16).unwrap();
    let mut v = buf.into_vec();
    let buf = RustBuffer::try_new(v, 17).unwrap();
    v = buf.into_vec();
    assert!(
        v.capacity() >= 32,
        "expected geometric growth, got {}",
        v.capacity()
    );
}
