#![forbid(unsafe_code)]

use core::mem::{align_of, offset_of, size_of};

use landlock_pidfd_box::sys::uapi::*;
use landlock_pidfd_policy::parse_json_with_limits;

#[test]
fn uapi_struct_layouts_and_arch_flags() {
    let raw = include_str!("fixtures.json");
    let root = parse_json_with_limits(raw, 256 * 1024, 16, 32_768).unwrap();
    let uapi = root
        .as_object()
        .unwrap()
        .get("uapi_reference")
        .unwrap()
        .as_object()
        .unwrap();
    let layouts = uapi
        .get("struct_layouts_bytes")
        .unwrap()
        .as_object()
        .unwrap();

    let rs = layouts
        .get("LandlockRulesetAttr")
        .unwrap()
        .as_object()
        .unwrap();
    assert_eq!(
        size_of::<LandlockRulesetAttr>(),
        rs.get("size").unwrap().as_i64().unwrap() as usize
    );
    assert_eq!(
        align_of::<LandlockRulesetAttr>(),
        rs.get("align").unwrap().as_i64().unwrap() as usize
    );
    let rs_off = rs.get("offsets").unwrap().as_object().unwrap();
    assert_eq!(
        offset_of!(LandlockRulesetAttr, handled_access_fs),
        rs_off.get("handled_access_fs").unwrap().as_i64().unwrap() as usize
    );
    assert_eq!(
        offset_of!(LandlockRulesetAttr, handled_access_net),
        rs_off.get("handled_access_net").unwrap().as_i64().unwrap() as usize
    );
    assert_eq!(
        offset_of!(LandlockRulesetAttr, scoped),
        rs_off.get("scoped").unwrap().as_i64().unwrap() as usize
    );

    let pb = layouts
        .get("LandlockPathBeneathAttr")
        .unwrap()
        .as_object()
        .unwrap();
    assert_eq!(
        size_of::<LandlockPathBeneathAttr>(),
        pb.get("size").unwrap().as_i64().unwrap() as usize
    );
    assert_eq!(
        align_of::<LandlockPathBeneathAttr>(),
        pb.get("align").unwrap().as_i64().unwrap() as usize
    );
    let pb_off = pb.get("offsets").unwrap().as_object().unwrap();
    assert_eq!(
        offset_of!(LandlockPathBeneathAttr, allowed_access),
        pb_off.get("allowed_access").unwrap().as_i64().unwrap() as usize
    );
    assert_eq!(
        offset_of!(LandlockPathBeneathAttr, parent_fd),
        pb_off.get("parent_fd").unwrap().as_i64().unwrap() as usize
    );

    let np = layouts
        .get("LandlockNetPortAttr")
        .unwrap()
        .as_object()
        .unwrap();
    assert_eq!(
        size_of::<LandlockNetPortAttr>(),
        np.get("size").unwrap().as_i64().unwrap() as usize
    );
    assert_eq!(
        align_of::<LandlockNetPortAttr>(),
        np.get("align").unwrap().as_i64().unwrap() as usize
    );
    let np_off = np.get("offsets").unwrap().as_object().unwrap();
    assert_eq!(
        offset_of!(LandlockNetPortAttr, allowed_access),
        np_off.get("allowed_access").unwrap().as_i64().unwrap() as usize
    );
    assert_eq!(
        offset_of!(LandlockNetPortAttr, port),
        np_off.get("port").unwrap().as_i64().unwrap() as usize
    );

    let ca = layouts.get("CloneArgs").unwrap().as_object().unwrap();
    assert_eq!(
        size_of::<CloneArgs>(),
        ca.get("size").unwrap().as_i64().unwrap() as usize
    );
    assert_eq!(
        align_of::<CloneArgs>(),
        ca.get("align").unwrap().as_i64().unwrap() as usize
    );

    let si = layouts.get("SigInfo").unwrap().as_object().unwrap();
    assert_eq!(
        size_of::<SigInfo>(),
        si.get("size").unwrap().as_i64().unwrap() as usize
    );
    assert_eq!(
        align_of::<SigInfo>(),
        si.get("align").unwrap().as_i64().unwrap() as usize
    );
    let si_off = si.get("offsets").unwrap().as_object().unwrap();
    assert_eq!(
        offset_of!(SigInfo, si_signo),
        si_off.get("si_signo").unwrap().as_i64().unwrap() as usize
    );
    assert_eq!(
        offset_of!(SigInfo, si_errno),
        si_off.get("si_errno").unwrap().as_i64().unwrap() as usize
    );
    assert_eq!(
        offset_of!(SigInfo, si_code),
        si_off.get("si_code").unwrap().as_i64().unwrap() as usize
    );
    assert_eq!(
        offset_of!(SigInfo, si_pid),
        si_off.get("si_pid").unwrap().as_i64().unwrap() as usize
    );
    assert_eq!(
        offset_of!(SigInfo, si_uid),
        si_off.get("si_uid").unwrap().as_i64().unwrap() as usize
    );
    assert_eq!(
        offset_of!(SigInfo, si_status),
        si_off.get("si_status").unwrap().as_i64().unwrap() as usize
    );

    let pf = layouts.get("PollFd").unwrap().as_object().unwrap();
    assert_eq!(
        size_of::<PollFd>(),
        pf.get("size").unwrap().as_i64().unwrap() as usize
    );
    assert_eq!(
        align_of::<PollFd>(),
        pf.get("align").unwrap().as_i64().unwrap() as usize
    );

    let tv = layouts.get("TimeVal").unwrap().as_object().unwrap();
    assert_eq!(
        size_of::<TimeVal>(),
        tv.get("size").unwrap().as_i64().unwrap() as usize
    );
    assert_eq!(
        align_of::<TimeVal>(),
        tv.get("align").unwrap().as_i64().unwrap() as usize
    );
    let tv_off = tv.get("offsets").unwrap().as_object().unwrap();
    assert_eq!(
        offset_of!(TimeVal, tv_sec),
        tv_off.get("tv_sec").unwrap().as_i64().unwrap() as usize
    );
    assert_eq!(
        offset_of!(TimeVal, tv_usec),
        tv_off.get("tv_usec").unwrap().as_i64().unwrap() as usize
    );

    let ru = layouts.get("RUsage").unwrap().as_object().unwrap();
    assert_eq!(
        size_of::<RUsage>(),
        ru.get("size").unwrap().as_i64().unwrap() as usize
    );
    assert_eq!(
        align_of::<RUsage>(),
        ru.get("align").unwrap().as_i64().unwrap() as usize
    );
    let ru_off = ru.get("offsets").unwrap().as_object().unwrap();
    assert_eq!(
        offset_of!(RUsage, ru_utime),
        ru_off.get("ru_utime").unwrap().as_i64().unwrap() as usize
    );
    assert_eq!(
        offset_of!(RUsage, ru_stime),
        ru_off.get("ru_stime").unwrap().as_i64().unwrap() as usize
    );
    assert_eq!(
        offset_of!(RUsage, ru_maxrss),
        ru_off.get("ru_maxrss").unwrap().as_i64().unwrap() as usize
    );
    assert_eq!(
        offset_of!(RUsage, ru_minflt),
        ru_off.get("ru_minflt").unwrap().as_i64().unwrap() as usize
    );
    assert_eq!(
        offset_of!(RUsage, ru_majflt),
        ru_off.get("ru_majflt").unwrap().as_i64().unwrap() as usize
    );
    assert_eq!(
        offset_of!(RUsage, ru_inblock),
        ru_off.get("ru_inblock").unwrap().as_i64().unwrap() as usize
    );
    assert_eq!(
        offset_of!(RUsage, ru_oublock),
        ru_off.get("ru_oublock").unwrap().as_i64().unwrap() as usize
    );
    assert_eq!(
        offset_of!(RUsage, ru_nvcsw),
        ru_off.get("ru_nvcsw").unwrap().as_i64().unwrap() as usize
    );
    assert_eq!(
        offset_of!(RUsage, ru_nivcsw),
        ru_off.get("ru_nivcsw").unwrap().as_i64().unwrap() as usize
    );

    let constants = uapi.get("constants").unwrap().as_object().unwrap();
    assert_eq!(
        CLD_DUMPED as i64,
        constants.get("CLD_DUMPED").unwrap().as_i64().unwrap()
    );
    let waitid_by_arch = uapi
        .get("syscalls_arch_specific")
        .unwrap()
        .as_object()
        .unwrap()
        .get(std::env::consts::ARCH)
        .unwrap()
        .as_object()
        .unwrap();
    assert_eq!(
        SYS_WAITID,
        waitid_by_arch.get("SYS_waitid").unwrap().as_i64().unwrap()
    );

    // Verify openat flags match architecture table in fixtures.json.
    let arch_key = std::env::consts::ARCH;
    let arch_flags = uapi
        .get("openat_flags_by_arch")
        .unwrap()
        .as_object()
        .unwrap()
        .get(arch_key)
        .unwrap()
        .as_object()
        .unwrap();
    let parse_hex = |k: &str| {
        i32::from_str_radix(
            arch_flags
                .get(k)
                .unwrap()
                .as_str()
                .unwrap()
                .trim_start_matches("0x"),
            16,
        )
        .unwrap()
    };
    assert_eq!(O_DIRECTORY, parse_hex("O_DIRECTORY"));
    assert_eq!(O_NOFOLLOW, parse_hex("O_NOFOLLOW"));
    assert_eq!(O_CLOEXEC, parse_hex("O_CLOEXEC"));
    assert_eq!(O_PATH, parse_hex("O_PATH"));

    // Verify dev_major/dev_minor helpers match Linux sysmacros for 1:3..1:9.
    assert_eq!((dev_major(0x0103), dev_minor(0x0103)), (1, 3));
    assert_eq!((dev_major(0x0109), dev_minor(0x0109)), (1, 9));
}

#[cfg(feature = "mutants")]
#[test]
fn mutant_unpacked_path_beneath_attr_diverges_from_uapi_12_bytes() {
    #[repr(C)]
    #[allow(dead_code)]
    struct UnpackedLandlockPathBeneathAttr {
        allowed_access: u64,
        parent_fd: i32,
    }
    assert_eq!(size_of::<LandlockPathBeneathAttr>(), 12);
    assert_eq!(size_of::<UnpackedLandlockPathBeneathAttr>(), 16);
    assert_ne!(
        size_of::<UnpackedLandlockPathBeneathAttr>(),
        size_of::<LandlockPathBeneathAttr>(),
        "removing packed inflates LandlockPathBeneathAttr from 12 to 16 bytes"
    );
}
