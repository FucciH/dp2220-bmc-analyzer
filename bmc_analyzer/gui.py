from __future__ import annotations

import datetime as dt
import threading
import webbrowser
import sys
from pathlib import Path
from typing import Optional
from tkinter import BOTH, DISABLED, END, LEFT, NORMAL, RIGHT, Button, Entry, Frame, Label, StringVar, Tk, TclError, filedialog, messagebox

from .cli import analyze
from .gui_input import dropped_path, output_base, validated_source

try:
    from tkinterdnd2 import DND_FILES, TkinterDnD
except ImportError:
    DND_FILES = None
    TkinterDnD = None


class AnalyzerApp:
    def __init__(self, root: Tk, drag_enabled: bool = False) -> None:
        self.root = root
        self.root.title("DP2220 BMC 日志一键解析")
        self.root.geometry("760x450")
        self.root.minsize(680, 430)
        self.issue = StringVar()
        self.status = StringVar(value="请选择 AMI BMC 日志压缩包、已解压目录或批量日志文件夹。")
        self.source: Optional[Path] = None
        self.busy = False

        container = Frame(root, padx=28, pady=26)
        container.pack(fill=BOTH, expand=True)
        Label(container, text="DP2220 BMC 日志一键解析", font=("Helvetica", 22, "bold")).pack(anchor="w")
        Label(container, text="读取设备信息、SEL、当前告警、传感器与 Intel BAFI Crashdump", fg="#52657a").pack(anchor="w", pady=(4, 22))
        hint = "将日志压缩包或文件夹拖到这里（仅本机处理）" if drag_enabled else "请选择日志文件（拖拽未启用，可使用下方按钮）"
        self.path_label = Label(container, text=hint, anchor="w", justify=LEFT, wraplength=680, bg="#eef3f8", padx=12, pady=12)
        self.path_label.pack(fill="x")
        Label(container, text="实际故障描述（可选；批量时默认用各文件名选择取证方向）", fg="#52657a").pack(anchor="w", pady=(10, 0))
        Entry(container, textvariable=self.issue).pack(fill="x")
        actions = Frame(container)
        actions.pack(fill="x", pady=18)
        self.file_button = Button(actions, text="选择压缩包", command=self.choose_file, width=15)
        self.file_button.pack(side=LEFT)
        self.folder_button = Button(actions, text="选择日志文件夹", command=self.choose_directory, width=15)
        self.folder_button.pack(side=LEFT, padx=8)
        self.run_button = Button(actions, text="开始一键解析", command=self.run, state=DISABLED, width=16)
        self.run_button.pack(side=RIGHT)
        Label(container, textvariable=self.status, anchor="w", justify=LEFT, wraplength=680, fg="#375a7f").pack(fill="x")
        Label(container, text="支持目录、ZIP/TAR/RAR/7z；PPT/PDF 不属于原始日志。", fg="#52657a").pack(anchor="w", pady=(8, 0))
        if drag_enabled:
            for widget in (root, container, self.path_label):
                widget.drop_target_register(DND_FILES)
                widget.dnd_bind("<<Drop>>", self.on_drop)

    def on_drop(self, event):
        if self.busy:
            self.status.set("正在解析，请完成后再拖入其他日志。")
            return "refuse_drop"
        try:
            self.set_source(dropped_path(event.data, self.root.tk.splitlist))
        except (ValueError, TclError, OSError) as exc:
            messagebox.showwarning("无法选择日志", str(exc))
            return "refuse_drop"
        return "copy"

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
        if self.busy:
            return
        try:
            self.source = validated_source(source)
        except (ValueError, OSError) as exc:
            messagebox.showwarning("无法选择日志", str(exc))
            return
        self.path_label.config(text=str(self.source))
        self.status.set("已选择，点击“开始一键解析”。")
        self.run_button.config(state=NORMAL)

    def run(self) -> None:
        if self.source is None or self.busy:
            return
        self.busy = True
        self.file_button.config(state=DISABLED)
        self.folder_button.config(state=DISABLED)
        self.run_button.config(state=DISABLED)
        self.status.set("正在解压并分析，请稍候……")
        threading.Thread(target=self._worker, args=(self.source, self.issue.get()), daemon=True).start()

    def _worker(self, source: Path, issue: str = "") -> None:
        try:
            timestamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S-%f")
            output = output_base() / timestamp
            result = analyze(source, output, issue, progress=lambda text: self.root.after(0, lambda value=text: self.status.set(value)))
        except Exception as exc:
            # Python clears the exception variable when leaving except.
            self.root.after(0, lambda detail=str(exc): self._failed(detail))
            return
        self.root.after(0, lambda: self._completed(result))

    def _failed(self, detail: str) -> None:
        self._unlock()
        self.run_button.config(state=NORMAL)
        self.status.set("解析失败，请检查输入格式。")
        messagebox.showerror("解析失败", detail)

    def _completed(self, result: dict) -> None:
        self._unlock()
        self.run_button.config(state=NORMAL)
        warning_count = len(result.get("warnings", []))
        warning_text = f"，有 {warning_count} 条需核实提示" if warning_count else ""
        self.status.set(f"完成：识别 {len(result['items'])} 份日志快照{warning_text}，报告已在浏览器打开。")
        webbrowser.open(result["index"].as_uri())
        message = f"识别 {len(result['items'])} 份日志快照{warning_text}。\n报告目录：{result['index'].parent}"
        if warning_count:
            message += "\n\n" + "\n".join(result["warnings"][:5])
            messagebox.showwarning("解析完成（有警告）", message)
        else:
            messagebox.showinfo("解析完成", message)

    def _unlock(self) -> None:
        self.busy = False
        self.file_button.config(state=NORMAL)
        self.folder_button.config(state=NORMAL)


def main() -> None:
    drag_enabled = False
    drag_error = ""
    if TkinterDnD is not None:
        try:
            root = TkinterDnD.Tk()
            drag_enabled = True
        except (RuntimeError, TclError) as exc:
            root = Tk()
            drag_error = str(exc)
    else:
        root = Tk()
    app = AnalyzerApp(root, drag_enabled)
    if drag_error:
        root.after(100, lambda: messagebox.showwarning("拖拽组件未加载", "可继续使用选择按钮。请确认 EXE 包含 tkdnd 资源。\n" + drag_error))
    if len(sys.argv) == 2:
        app.set_source(Path(sys.argv[1]))
    elif len(sys.argv) > 2:
        root.after(100, lambda: messagebox.showwarning("请选择一个输入", "一次打开一个日志包；多个日志请放在同一个文件夹后选择该文件夹。"))
    root.mainloop()


if __name__ == "__main__":
    main()
