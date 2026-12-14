// Windows 下 release 版不弹控制台窗口
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    // 尽量早地记下进程入口时间：日志初始化和参数解析都在 `run` 里，
    // 这段耗时以前混在"进程启动"里看不出来。
    ihbut_login_lib::mark_entry();
    ihbut_login_lib::run()
}
