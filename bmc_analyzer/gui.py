from __future__ import annotations

import datetime as dt
import threading
import webbrowser
from pathlib import Path
from typing import Optional
from tkinter import BOTH, DISABLED, END, LEFT, NORMAL, RIGHT, Button, Frame, Label, StringVar, Tk, filedialog, messagebox

from .cli import analyze


class AnalyzerApp:
    def __init__(self, root: Tk) -> None:
        self.root = root
        self.root.title("DP2220 BMC 日志一键解析")
        self.root.geometry("680x300")
        self.root.minsize(600, 280)
        self.status = StringVar(value="请选择 AMI BMC 日志压缩包、已解压目录或批量日志文件夹。")
        self.source: Optional[Path] = None

        container = Frame(root, padx=28, pady=26)
        container.pack(fill=BOTH, expand=True)
        Label(container, text="DP2220 BMC 日志一键解析", font=("Helvetica", 22, "bold")).pack(anchor="w")
        Label(container, text="读取设备信息、SEL、当前告警、传感器与 Intel BAFI Crashdump", fg="#52657a").pack(anchor="w", pady=(4, 22))
        self.path_label = Label(container, text="尚未选择文件", anchor="w", justify=LEFT, wraplength=610, bg="#eef3f8", padx=12, pady=12)
        self.path_label.pack(fill="x")
        actions = Frame(container)
        actions.pack(fill="x", pady=18)
        Button(actions, text="选择压缩包", command=self.choose_file, width=15).pack(side=LEFT)
        Button(actions, text="选择日志文件夹", command=self.choose_directory, width=15).pack(side=LEFT, padx=8)
        self.run_button = Button(actions, text="开始一键解析", command=self.run, state=DISABLED, width=16)
        self.run_button.pack(side=RIGHT)
        Label(container, textvariable=self.status, anchor="w", justify=LEFT, fg="#375a7f").pack(fill="x")

    def choose_file(self) -> None:
        selected = filedialog.askopenfilename(
            title="选择 BMC 日志压缩包",
            filetypes=[("BMC 日志", "*.rar *.zip *.tar *.tgz *.gz *.7z"), ("全部文件", "*")],
        )
        if selected:
            self.set_source(Path(selected))

    def choose_directory(self) -> None:
        selected = filedialog.askdirectory(title="选择已解压日志目录或包含多个压缩包的文件夹")
        if selected:
            self.set_source(Path(selected))

    def set_source(self, source: Path) -> None:
        self.source = source
        self.path_label.config(text=str(source))
        self.status.set("已选择，点击“开始一键解析”。")
        self.run_button.config(state=NORMAL)

    def run(self) -> None:
        if self.source is None:
            return
        self.run_button.config(state=DISABLED)
        self.status.set("正在解压并分析，请稍候……")
        threading.Thread(target=self._worker, daemon=True).start()

    def _worker(self) -> None:
        try:
            timestamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
            output = Path.cwd() / "output" / timestamp
            result = analyze(self.source, output)
        except Exception as exc:
            self.root.after(0, lambda: self._failed(str(exc)))
            return
        self.root.after(0, lambda: self._completed(result))

    def _failed(self, detail: str) -> None:
        self.run_button.config(state=NORMAL)
        self.status.set("解析失败，请检查输入格式。")
        messagebox.showerror("解析失败", detail)

    def _completed(self, result: dict) -> None:
        self.run_button.config(state=NORMAL)
        warning_count = len(result.get("warnings", []))
        warning_text = f"，跳过 {warning_count} 个异常压缩包" if warning_count else ""
        self.status.set(f"完成：识别 {len(result['items'])} 台服务器{warning_text}，报告已在浏览器打开。")
        webbrowser.open(result["index"].as_uri())
        message = f"识别 {len(result['items'])} 台服务器{warning_text}。\n报告目录：{result['index'].parent}"
        if warning_count:
            message += "\n\n" + "\n".join(result["warnings"][:5])
            messagebox.showwarning("解析完成（有警告）", message)
        else:
            messagebox.showinfo("解析完成", message)


def main() -> None:
    root = Tk()
    AnalyzerApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
