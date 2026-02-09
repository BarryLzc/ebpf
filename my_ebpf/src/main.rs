use aya::programs::TracePoint; // 替换原来的 Kprobe
#[rustfmt::skip]
use log::{debug, warn};
use tokio::signal;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // 1. 初始化用户态日志打印器（控制屏幕上打印出来的格式）
    env_logger::init();

    // 2. 解除内存锁定限制 (RLIMIT_MEMLOCK)
    // 在旧内核中，eBPF 程序占用的内存被视为“锁定内存”。如果不设为无限，内核会拒绝加载较复杂的 BPF 程序。
    // Bump the memlock rlimit. This is needed for older kernels that don't use the
    // new memcg based accounting, see https://lwn.net/Articles/837122/
    let rlim = libc::rlimit {
        rlim_cur: libc::RLIM_INFINITY,
        rlim_max: libc::RLIM_INFINITY,
    };
    let ret = unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &rlim) };
    if ret != 0 {
        debug!("remove limit on locked memory failed, ret is: {ret}");
    }

    // 3. 加载 eBPF 字节码
    // 将编译好的内核态程序（my_ebpf）作为二进制字节流加载进内存。
    // concat!(env!("OUT_DIR"), "/my_ebpf") 会指向编译过程中自动生成的 .p.o 文件。
    // This will include your eBPF object file as raw bytes at compile-time and load it at
    // runtime. This approach is recommended for most real-world use cases. If you would
    // like to specify the eBPF program at runtime rather than at compile-time, you can
    // reach for `Bpf::load_file` instead.
    let mut ebpf = aya::Ebpf::load(aya::include_bytes_aligned!(concat!(
        env!("OUT_DIR"),
        "/my_ebpf"
    )))?;
    // 4. 初始化 eBPF 日志通道 (aya-log)
    // 这一步在内核和用户态之间建立连接，使得内核里的 info!() 能传到用户态控制台。
    match aya_log::EbpfLogger::init(&mut ebpf) {
        Err(e) => {
            // This can happen if you remove all log statements from your eBPF program.
            warn!("failed to initialize eBPF logger: {e}");
        }
        Ok(logger) => {
            // 将日志通道包装成 Tokio 的异步文件描述符，以便非阻塞读取。
            let mut logger =
                tokio::io::unix::AsyncFd::with_interest(logger, tokio::io::Interest::READABLE)?;
            // 开启一个后台协程 (Task)，不停地从内核缓冲区“抽水”把日志打印出来。
            tokio::task::spawn(async move {
                loop {
                    let mut guard = logger.readable_mut().await.unwrap();
                    guard.get_inner_mut().flush();
                    guard.clear_ready();
                }
            });
        }
    }
    // 5. 获取并转换程序类型
    // 从加载的对象中通过名字 "my_ebpf" 找到对应的程序，并声明它是一个 KProbe 类型。
    let program: &mut TracePoint = ebpf.program_mut("my_ebpf").unwrap().try_into()?;
    // 6. 将 eBPF 程序加载进内核
    // 此时内核会检查你的代码是否安全（校验器 Verifier 介入）。
    program.load()?;
    // 7. 挂载到内核函数
    // Kprobe挂载点告诉内核：一旦进入 "try_to_wake_up" 函数，就触发我的 eBPF 代码;
    // Tracepoint 挂载点, 格式通常为: program.attach("category", "name"), 例如挂载到 sched_process_exec:
    // 这里的 0 表示函数起始处的偏移量。
    program.attach("sched", "sched_process_exec")?;
    // 8. 阻塞等待退出信号
    // 程序运行到这里会停住，直到你按下 Ctrl+C。
    let ctrl_c = signal::ctrl_c();
    println!("Waiting for Ctrl-C...");
    // 等待信号触发
    ctrl_c.await?;
    // 9. 优雅退出
    // 当 main 函数结束时，ebpf 变量会被丢弃（Drop），Aya 会自动帮你从内核中移除挂钩。
    println!("Exiting...");

    Ok(())
}
