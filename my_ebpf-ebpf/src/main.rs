#![no_std]
#![no_main]

use aya_ebpf::{macros::kprobe, programs::ProbeContext};
use aya_log_ebpf::info;
use aya_ebpf::helpers::{bpf_get_current_comm, bpf_get_current_pid_tgid};
use aya_ebpf::{macros::tracepoint, programs::TracePointContext}; // 1. 导入 tracepoint 和对应的 Context

#[tracepoint] // 2. 将宏从 kprobe 改为 tracepoint
pub fn my_ebpf(ctx: TracePointContext) -> u32 {
    match try_my_ebpf(ctx) {
        Ok(ret) => ret,
        Err(ret) => ret,
    }
}

fn try_my_ebpf(ctx: TracePointContext) -> Result<u32, u32> {
    // 仅获取 PID，不处理任何字符串或数组
    let pid = (bpf_get_current_pid_tgid() >> 32) as u32;

    // 只打印数字
    info!(&ctx, "KPROBE TRIGGERED BY PID: {}", pid);

    Ok(0)
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";
