#!/usr/bin/env python3
import os
import sys
import time
import json
import socket
import platform
import argparse
import psutil

SCHEMA_VERSION = "1.0.0"


def prune_nones(obj):
    """递归移除值为 None、空字典、空列表的键（保留 0/False）"""
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            pv = prune_nones(v)
            if pv is None:
                continue
            if isinstance(pv, (dict, list)) and len(pv) == 0:
                continue
            out[k] = pv
        return out
    elif isinstance(obj, list):
        out = [prune_nones(v) for v in obj]
        out = [v for v in out if not (v is None or (isinstance(v, (dict, list)) and len(v) == 0))]
        return out
    else:
        return obj


class SystemMonitor:
    def __init__(self, interval=1.0, pernic=False, perdisk=False, top_n=0, exclude_ifaces=None, prune=False):
        self.interval = float(interval)
        self.pernic = bool(pernic)
        self.perdisk = bool(perdisk)
        self.top_n = int(top_n) if top_n else 0
        self.exclude_ifaces = set(exclude_ifaces or [])
        self.prune = bool(prune)

        # 历史数据用于计算速率
        self.prev = {
            "timestamp": None,
            "net_total": None,
            "net_pernic": {},
            "disk_total": None,
            "disk_perdisk": {},
            "primed_pids": set()
        }

    def _calculate_rate(self, now, current, previous, fields):
        """计算速率指标"""
        if previous is None or self.prev["timestamp"] is None:
            return {f"{field}_per_sec": None for field in fields}

        dt = max(now - self.prev["timestamp"], 1e-6)
        rates = {}

        for field in fields:
            try:
                current_val = getattr(current, field, 0)
                previous_val = getattr(previous, field, 0)
                diff = max(current_val - previous_val, 0)
                rates[f"{field}_per_sec"] = diff / dt
            except Exception:
                rates[f"{field}_per_sec"] = None

        return rates

    def collect_meta(self, timestamp):
        """采集元数据信息"""
        try:
            boot_time = psutil.boot_time()
            uptime = max(0.0, timestamp - boot_time)
        except Exception:
            boot_time = None
            uptime = None

        return {
            "schema_version": SCHEMA_VERSION,
            "timestamp": timestamp,
            "hostname": socket.gethostname(),
            "platform": {
                "system": platform.system(),
                "release": platform.release(),
                "version": platform.version(),
                "machine": platform.machine(),
                "python_version": platform.python_version()
            },
            "boot_time": boot_time,
            "uptime_seconds": uptime
        }

    def collect_cpu(self):
        """采集 CPU 相关指标"""
        # CPU 使用率（在主循环中已经阻塞采样）
        cpu_usage_total = psutil.cpu_percent(interval=None)
        cpu_usage_cores = psutil.cpu_percent(interval=None, percpu=True)

        # CPU 时间百分比
        cpu_times = psutil.cpu_times_percent(interval=None)

        # CPU 频率
        cpu_freq = None
        try:
            freq = psutil.cpu_freq()
            if freq:
                cpu_freq = {
                    "current_mhz": freq.current,
                    "min_mhz": freq.min,
                    "max_mhz": freq.max
                }
        except Exception:
            pass

        return {
            "logical_cores": psutil.cpu_count(logical=True),
            "physical_cores": psutil.cpu_count(logical=False),
            "usage": {
                "total_percent": cpu_usage_total,
                "per_core_percent": cpu_usage_cores
            },
            "times_percent": {
                "user": getattr(cpu_times, "user", None),
                "system": getattr(cpu_times, "system", None),
                "idle": getattr(cpu_times, "idle", None),
                "nice": getattr(cpu_times, "nice", None),
                "iowait": getattr(cpu_times, "iowait", None),
                "irq": getattr(cpu_times, "irq", None),
                "softirq": getattr(cpu_times, "softirq", None),
                "steal": getattr(cpu_times, "steal", None)
            },
            "frequency": cpu_freq
        }

    def collect_memory(self):
        """采集内存相关指标"""
        vm = psutil.virtual_memory()
        swap = psutil.swap_memory()

        return {
            "virtual": {
                "total_bytes": vm.total,
                "available_bytes": vm.available,
                "used_bytes": vm.used,
                "free_bytes": vm.free,
                "percent": vm.percent,
                "buffers_bytes": getattr(vm, "buffers", None),
                "cached_bytes": getattr(vm, "cached", None),
                "shared_bytes": getattr(vm, "shared", None)
            },
            "swap": {
                "total_bytes": swap.total,
                "used_bytes": swap.used,
                "free_bytes": swap.free,
                "percent": swap.percent
            }
        }

    def collect_load(self):
        """采集系统负载"""
        try:
            load1, load5, load15 = os.getloadavg()
            return {
                "load_1min": load1,
                "load_5min": load5,
                "load_15min": load15
            }
        except Exception:
            return {}

    def collect_disk(self, timestamp):
        """采集磁盘相关指标"""
        # 总体磁盘 IO
        disk_total = psutil.disk_io_counters()
        disk_rates = self._calculate_rate(
            timestamp, disk_total, self.prev["disk_total"],
            ["read_bytes", "write_bytes", "read_count", "write_count"]
        )

        # 每个磁盘的 IO（可选）
        per_disk = None
        if self.perdisk:
            disk_perdisk = psutil.disk_io_counters(perdisk=True)
            per_disk = {}

            for device, counters in disk_perdisk.items():
                prev_counters = self.prev["disk_perdisk"].get(device)
                rates = self._calculate_rate(
                    timestamp, counters, prev_counters,
                    ["read_bytes", "write_bytes"]
                )

                per_disk[device] = {
                    "read_bytes_per_sec": rates["read_bytes_per_sec"],
                    "write_bytes_per_sec": rates["write_bytes_per_sec"],
                    "read_count": getattr(counters, "read_count", None),
                    "write_count": getattr(counters, "write_count", None)
                }

            self.prev["disk_perdisk"] = disk_perdisk

        # 磁盘分区使用情况
        partitions = []
        try:
            for partition in psutil.disk_partitions():
                if partition.fstype in ("", "autofs"):
                    continue

                try:
                    usage = psutil.disk_usage(partition.mountpoint)
                    partitions.append({
                        "device": partition.device,
                        "mountpoint": partition.mountpoint,
                        "fstype": partition.fstype,
                        "total_bytes": usage.total,
                        "used_bytes": usage.used,
                        "free_bytes": usage.free,
                        "percent": usage.percent
                    })
                except Exception:
                    continue
        except Exception:
            pass

        # 更新历史数据
        self.prev["disk_total"] = disk_total

        return {
            "io_total": {
                "read_bytes_per_sec": disk_rates["read_bytes_per_sec"],
                "write_bytes_per_sec": disk_rates["write_bytes_per_sec"],
                "read_count_per_sec": disk_rates["read_count_per_sec"],
                "write_count_per_sec": disk_rates["write_count_per_sec"]
            },
            "io_per_disk": per_disk,
            "partitions": partitions
        }

    def collect_network(self, timestamp):
        """采集网络相关指标"""
        # 总体网络 IO
        net_total = psutil.net_io_counters()
        net_rates = self._calculate_rate(
            timestamp, net_total, self.prev["net_total"],
            ["bytes_recv", "bytes_sent", "packets_recv", "packets_sent"]
        )

        # 每个网卡的 IO（可选）
        per_nic = None
        if self.pernic:
            net_pernic = psutil.net_io_counters(pernic=True)
            per_nic = {}

            for nic, counters in net_pernic.items():
                if nic in self.exclude_ifaces:
                    continue

                prev_counters = self.prev["net_pernic"].get(nic)
                rates = self._calculate_rate(
                    timestamp, counters, prev_counters,
                    ["bytes_recv", "bytes_sent"]
                )

                per_nic[nic] = {
                    "bytes_recv_per_sec": rates["bytes_recv_per_sec"],
                    "bytes_sent_per_sec": rates["bytes_sent_per_sec"],
                    "packets_recv": getattr(counters, "packets_recv", None),
                    "packets_sent": getattr(counters, "packets_sent", None)
                }

            self.prev["net_pernic"] = net_pernic

        # 更新历史数据
        self.prev["net_total"] = net_total

        return {
            "io_total": {
                "bytes_recv_per_sec": net_rates["bytes_recv_per_sec"],
                "bytes_sent_per_sec": net_rates["bytes_sent_per_sec"],
                "packets_recv_per_sec": net_rates["packets_recv_per_sec"],
                "packets_sent_per_sec": net_rates["packets_sent_per_sec"]
            },
            "io_per_nic": per_nic
        }

    def collect_processes(self):
        """采集进程相关指标"""
        # 进程状态统计
        summary = {
            "total": 0,
            "running": 0,
            "sleeping": 0,
            "zombie": 0,
            "stopped": 0
        }

        # Top 进程（可选）
        top_processes = None
        processes_data = []

        for proc in psutil.process_iter(attrs=["pid", "name", "status", "username"]):
            summary["total"] += 1

            # 统计进程状态
            status = proc.info.get("status")
            if status == psutil.STATUS_RUNNING:
                summary["running"] += 1
            elif status == psutil.STATUS_SLEEPING:
                summary["sleeping"] += 1
            elif status == psutil.STATUS_ZOMBIE:
                summary["zombie"] += 1
            elif status == psutil.STATUS_STOPPED:
                summary["stopped"] += 1

            # 收集 Top 进程信息
            if self.top_n > 0:
                try:
                    proc_info = {
                        "pid": proc.info["pid"],
                        "name": proc.info.get("name"),
                        "username": proc.info.get("username"),
                        "cpu_percent": proc.cpu_percent(interval=None),
                        "memory_percent": proc.memory_percent()
                    }

                    memory_info = proc.memory_info()
                    proc_info["rss_bytes"] = memory_info.rss

                    processes_data.append(proc_info)
                except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                    continue

        # 生成 Top 进程列表
        if self.top_n > 0 and processes_data:
            top_processes = {
                "by_cpu": sorted(
                    [p for p in processes_data if p.get("cpu_percent") is not None],
                    key=lambda x: x["cpu_percent"],
                    reverse=True
                )[:self.top_n],
                "by_memory": sorted(
                    [p for p in processes_data if p.get("rss_bytes") is not None],
                    key=lambda x: x["rss_bytes"],
                    reverse=True
                )[:self.top_n]
            }

        return {
            "summary": summary,
            "top": top_processes
        }

    def collect_sensors(self):
        """采集传感器数据"""
        sensors_data = {}

        # 温度传感器
        try:
            temperatures = psutil.sensors_temperatures()
            if temperatures:
                temp_data = {}
                for name, entries in temperatures.items():
                    values = [entry.current for entry in entries if
                              hasattr(entry, "current") and entry.current is not None]
                    if values:
                        temp_data[name] = {
                            "max_celsius": max(values),
                            "count": len(values)
                        }
                if temp_data:
                    sensors_data["temperatures"] = temp_data
        except Exception:
            pass

        # 风扇传感器
        try:
            fans = psutil.sensors_fans()
            if fans:
                fan_data = {}
                for name, entries in fans.items():
                    values = [entry.current for entry in entries if
                              hasattr(entry, "current") and entry.current is not None]
                    if values:
                        fan_data[name] = {
                            "max_rpm": max(values),
                            "count": len(values)
                        }
                if fan_data:
                    sensors_data["fans"] = fan_data
        except Exception:
            pass

        # 电池状态
        try:
            battery = psutil.sensors_battery()
            if battery:
                sensors_data["battery"] = {
                    "percent": battery.percent,
                    "seconds_left": battery.secsleft,
                    "power_plugged": battery.power_plugged
                }
        except Exception:
            pass

        return sensors_data

    def collect_os_extras(self):
        """采集操作系统特定的额外指标"""
        if platform.system() != "Linux":
            return {}

        extras = {}

        # 从 /proc/loadavg 获取运行中进程数
        try:
            with open("/proc/loadavg", "r") as f:
                parts = f.read().strip().split()
                if len(parts) >= 4 and "/" in parts[3]:
                    running, total = parts[3].split("/")
                    extras["procs_running"] = int(running)
                    extras["procs_total"] = int(total)
        except Exception:
            pass

        # 从 /proc/stat 获取阻塞进程数
        try:
            with open("/proc/stat", "r") as f:
                for line in f:
                    if line.startswith("procs_blocked"):
                        extras["procs_blocked"] = int(line.split()[1])
                        break
        except Exception:
            pass

        # CPU 统计信息
        try:
            cpu_stats = psutil.cpu_stats()
            extras["cpu_stats"] = {
                "ctx_switches": getattr(cpu_stats, "ctx_switches", None),
                "interrupts": getattr(cpu_stats, "interrupts", None),
                "soft_interrupts": getattr(cpu_stats, "soft_interrupts", None),
                "syscalls": getattr(cpu_stats, "syscalls", None)
            }
        except Exception:
            pass

        return extras

    def prime_processes(self):
        """为进程 CPU 使用率计算建立基线"""
        if self.top_n <= 0:
            return

        self.prev["primed_pids"].clear()
        for proc in psutil.process_iter(attrs=["pid"]):
            try:
                proc.cpu_percent(interval=None)
                self.prev["primed_pids"].add(proc.info["pid"])
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue

    def collect_once(self):
        """执行一次完整的系统指标采集"""
        # 建立进程 CPU 基线
        self.prime_processes()

        # 阻塞采样，获取稳定的 CPU 使用率
        psutil.cpu_percent(interval=self.interval)

        # 记录采样时间
        timestamp = time.time()

        # 采集各模块数据
        data = {
            "meta": self.collect_meta(timestamp),
            "cpu": self.collect_cpu(),
            "memory": self.collect_memory(),
            "load": self.collect_load(),
            "disk": self.collect_disk(timestamp),
            "network": self.collect_network(timestamp),
            "sensors": self.collect_sensors(),
            "processes": self.collect_processes(),
            "os_extras": self.collect_os_extras()
        }

        # 更新历史时间戳
        self.prev["timestamp"] = timestamp

        # 清理空值（可选）
        if self.prune:
            data = prune_nones(data)

        return data


def main():
    parser = argparse.ArgumentParser(
        description="跨平台系统监控工具（不包含 GPU 指标）"
    )

    parser.add_argument(
        "--interval",
        type=float,
        default=1.0,
        help="采样间隔（秒）"
    )

    parser.add_argument(
        "--pernic",
        action="store_true",
        help="包含每个网卡的详细速率"
    )

    parser.add_argument(
        "--perdisk",
        action="store_true",
        help="包含每个磁盘的详细速率"
    )

    parser.add_argument(
        "--top",
        type=int,
        default=0,
        help="包含 Top N 进程（按 CPU 和内存排序）"
    )

    parser.add_argument(
        "--exclude-ifaces",
        type=str,
        default="",
        help="要排除的网卡名称（逗号分隔）"
    )

    parser.add_argument(
        "--format",
        choices=["jsonl", "json"],
        default="jsonl",
        help="输出格式：jsonl（一行一个JSON）或 json（格式化输出）"
    )

    parser.add_argument(
        "--once",
        action="store_true",
        help="只采集一次然后退出"
    )

    parser.add_argument(
        "--prune",
        action="store_true",
        help="移除输出中的空值和空对象"
    )

    parser.add_argument(
        "--output",
        type=str,
        default="",
        help="输出文件路径（默认输出到标准输出）"
    )

    args = parser.parse_args()

    # 解析排除的网卡列表
    exclude_ifaces = []
    if args.exclude_ifaces:
        exclude_ifaces = [iface.strip() for iface in args.exclude_ifaces.split(",") if iface.strip()]

    # 创建监控器实例
    monitor = SystemMonitor(
        interval=args.interval,
        pernic=args.pernic,
        perdisk=args.perdisk,
        top_n=args.top,
        exclude_ifaces=exclude_ifaces,
        prune=args.prune
    )

    # 确定输出流
    if args.output:
        output_file = open(args.output, "a", encoding="utf-8")
    else:
        output_file = sys.stdout

    try:
        while True:
            # 采集数据
            data = monitor.collect_once()

            # 格式化输出
            if args.format == "jsonl":
                json_str = json.dumps(data, ensure_ascii=False, separators=(",", ":"))
                output_file.write(json_str + "\n")
            else:
                json_str = json.dumps(data, ensure_ascii=False, indent=2)
                output_file.write(json_str + "\n")

            output_file.flush()

            # 单次采集模式
            if args.once:
                break

    except KeyboardInterrupt:
        print("\n监控已停止", file=sys.stderr)
    except Exception as e:
        print(f"错误: {e}", file=sys.stderr)
        return 1
    finally:
        if args.output:
            output_file.close()

    return 0


if __name__ == "__main__":
    sys.exit(main())

