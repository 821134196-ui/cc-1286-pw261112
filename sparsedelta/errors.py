"""错误类型与 CLI 退出码。"""


class SparseDeltaError(Exception):
    """所有可预期错误的基类。"""

    exit_code = 2


class UsageError(SparseDeltaError):
    """命令行参数 / 用法错误。"""

    exit_code = 2


class PackageFormatError(SparseDeltaError):
    """差异包容器或清单格式非法、被截断或校验失败。"""

    exit_code = 4


class BaseMismatchError(SparseDeltaError):
    """当前基底镜像与差异包生成时绑定的基底版本不一致。"""

    exit_code = 3

    def __init__(self, message, details=None):
        super().__init__(message)
        #: 逐字段的失配明细，便于调用方记录证据。
        self.details = details or {}


class RestoreVerificationError(SparseDeltaError):
    """恢复后的内容散列或空洞布局与目标清单不一致。"""

    exit_code = 5


class JournalError(SparseDeltaError):
    """断点日志与当前差异包 / 暂存文件状态不一致。"""

    exit_code = 6
