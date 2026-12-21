//! Linux 进程 RSS 与 cgroup 内存读取（不可用时明确返回 `None`）。

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MemoryInfo {
    pub rss: Option<u64>,
    pub cgroup_bytes: Option<u64>,
}

/// 读取当前进程的常驻内存与容器 cgroup 内存使用量。
pub fn read_process_memory() -> MemoryInfo {
    MemoryInfo {
        rss: std::fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|content| parse_vm_rss_bytes(&content)),
        cgroup_bytes: read_cgroup_memory_bytes(),
    }
}

/// 从 `/proc/self/status` 内容解析 `VmRSS`（单位 kB 转为字节）。
pub fn parse_vm_rss_bytes(status_content: &str) -> Option<u64> {
    for line in status_content.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            let mut parts = rest.split_whitespace();
            let value = parts.next()?.parse::<u64>().ok()?;
            let unit = parts.next().unwrap_or("kB");
            let multiplier = match unit {
                "kB" => 1024,
                "mB" | "MB" => 1024 * 1024,
                _ => 1,
            };
            return value.checked_mul(multiplier);
        }
    }
    None
}

fn read_cgroup_memory_bytes() -> Option<u64> {
    for path in [
        "/sys/fs/cgroup/memory.current",
        "/sys/fs/cgroup/memory/memory.usage_in_bytes",
    ] {
        if let Some(bytes) = std::fs::read_to_string(path)
            .ok()
            .and_then(|content| parse_cgroup_bytes(&content))
        {
            return Some(bytes);
        }
    }
    None
}

pub fn parse_cgroup_bytes(content: &str) -> Option<u64> {
    content.trim().parse::<u64>().ok()
}

#[cfg(test)]
mod tests {
    use super::{parse_cgroup_bytes, parse_vm_rss_bytes};

    #[test]
    fn parses_vm_rss_from_proc_status() {
        let sample = "Name:\tciao-cors\nVmPeak:\t  204800 kB\nVmRSS:\t   18432 kB\nThreads:\t4\n";
        assert_eq!(parse_vm_rss_bytes(sample), Some(18_432 * 1024));
        assert_eq!(parse_vm_rss_bytes("Name:\tciao-cors\n"), None);
        assert_eq!(parse_vm_rss_bytes("VmRSS:\tinvalid kB\n"), None);
    }

    #[test]
    fn parses_cgroup_usage_with_trims() {
        assert_eq!(parse_cgroup_bytes(" 10485760\n"), Some(10_485_760));
        assert_eq!(parse_cgroup_bytes(""), None);
        assert_eq!(parse_cgroup_bytes("max"), None);
    }
}
