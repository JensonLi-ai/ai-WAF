"""AI-WAF 闭环管线入口：启动 engine 线程 + Web 面板。"""
import os
import sys
import threading

from . import config, db, engine, llm_client, miss_collector, safeline_api, web


def _check_regex_available():
    """容器/生产缺少 regex 时拒绝启动；开发模式仅警告并降级为标准库 re。"""
    try:
        import regex  # noqa: F401
        return
    except ImportError:
        pass
    in_container = os.path.exists("/.dockerenv")
    required = os.environ.get("REGEX_REQUIRED", "") == "1"
    if in_container or required:
        raise SystemExit(
            "拒绝启动：缺少 regex 依赖，正则匹配硬超时保护不可用。"
            "请执行 pip install regex")
    print("警告：未安装 regex，正则硬超时退化为标准库 re（无超时保护）",
          flush=True)


def main():
    print("AI-WAF starting: safeline=%s llm=%s db=%s" %
          (config.SAFELINE_BASE, config.LLM_BASE, config.DB_PATH), flush=True)
    _check_regex_available()
    db.init()
    if config.MISS_POLL_ENABLED:
        threading.Thread(target=miss_collector.serve, daemon=True,
                         name="miss-collector").start()
    if config.SAFELINE_AUTH_MODE == "openapi":
        safeline = safeline_api.OpenApiKeySafelineClient()
    else:
        safeline = safeline_api.JwtSafelineClient()
    llm = llm_client.LlmClient()
    eng = engine.Engine(safeline, llm)
    eng.start()
    web.serve(engine=eng)


if __name__ == "__main__":
    sys.exit(main())