import unittest
import time
from agent.tools.log_analyzer import (
    LogAnalyzerTool,
    LogCluster,
    LogAnalysisSummary,
    ParsedStackTrace,
    StackFrame,
)

class TestLogAnalyzerMatrix(unittest.TestCase):
    """
    智能日志聚类与组件归因 (Log Analyzer 2.0) 16 项全矩阵回归测试套件
    涵盖: 正向功能、业务逻辑交互、边界值与等价类、异常容错/安全与性能
    """

    def setUp(self):
        self.analyzer = LogAnalyzerTool()

    # ========================================================================
    # 一、 正向功能测试 (TC-FUNC-01 ~ TC-FUNC-04)
    # ========================================================================

    def test_tc_func_01_dynamic_variable_stripping_and_clustering(self):
        """TC-FUNC-01: 动态变量剥离与静态模板聚类 (100 条同源异参日志汇聚为 1 个模板)"""
        lines = []
        for i in range(100):
            lines.append(f"[ERROR] [trace=a1b{i:02x}] Order {9000+i} payment timeout after {3000+i}ms at 10.0.1.{i%10}")
        raw = "\n".join(lines)

        summary = self.analyzer.analyze_logs(raw)
        self.assertEqual(summary.total_lines, 100)
        # 必须收敛为唯一模板，频次为 100，不发生模板碎片膨胀
        self.assertEqual(len(summary.clusters), 1)
        cluster = summary.clusters[0]
        self.assertEqual(cluster.count, 100)
        self.assertIn("Order [*] payment timeout after [*] at <IP>", cluster.template)

    def test_tc_func_02_multiline_stack_merging_and_fingerprinting(self):
        """TC-FUNC-02: 多行异常堆栈 (Multiline Stack) 合并与指纹生成"""
        stack = """java.lang.NullPointerException: user entity is null
    at com.corp.order.service.OrderService.process(OrderService.java:101)
    at com.corp.order.controller.OrderController.submit(OrderController.java:55)
    at org.springframework.web.servlet.DispatcherServlet.doDispatch(DispatcherServlet.java:1072)
    at io.netty.channel.AbstractChannelHandlerContext.invokeChannelRead(AbstractChannelHandlerContext.java:379)
"""
        summary = self.analyzer.analyze_logs(stack)
        # 30 行堆栈不得按换行切分为独立模板，必须合并为单条事件
        self.assertEqual(len(summary.clusters), 1)
        cluster = summary.clusters[0]
        self.assertEqual(cluster.count, 1)
        self.assertIsNotNone(cluster.stack_hash)
        self.assertTrue(len(cluster.stack_hash) >= 8)

    def test_tc_func_03_multi_language_stack_parsing_and_attribution(self):
        """TC-FUNC-03: 多语言堆栈解析与直接微服务组件归因 (Java / Go / Python)"""
        # 1. Java 堆栈 -> order-service
        java_stack = """java.lang.NullPointerException: Cannot invoke method
    at com.corp.order.service.OrderService.createOrder(OrderService.java:42)
    at org.springframework.web.servlet.DispatcherServlet.doDispatch(DispatcherServlet.java:1072)
"""
        s_java = self.analyzer.analyze_logs(java_stack)
        self.assertIn("order-service", s_java.suspected_components)
        self.assertEqual(s_java.clusters[0].attributed_component, "order-service")

        # 2. Go goroutine 堆栈 -> user-service
        go_stack = """panic: runtime error: slice bounds out of range [:10] with capacity 0
goroutine 42 [running]:
github.com/corp/user/handler.GetUser(0x10, 0x20)
    /app/handler/user.go:45 +0x3a
github.com/corp/user/handler.(*Server).ServeHTTP(0x0, 0x1)
    /app/handler/server.go:120 +0x12
"""
        s_go = self.analyzer.analyze_logs(go_stack)
        self.assertIn("user-service", s_go.suspected_components)
        self.assertEqual(s_go.clusters[0].attributed_component, "user-service")

        # 3. Python Traceback -> auth-service
        py_stack = """Traceback (most recent call last):
  File "/usr/lib/python3.11/site-packages/flask/app.py", line 1820, in full_dispatch_request
    rv = self.dispatch_request()
  File "/app/corp/auth/jwt.py", line 45, in verify_token
    raise KeyError('token expired')
KeyError: 'token expired'
"""
        s_py = self.analyzer.analyze_logs(py_stack)
        self.assertIn("auth-service", s_py.suspected_components)
        self.assertEqual(s_py.clusters[0].attributed_component, "auth-service")

    def test_tc_func_04_new_pattern_spike_detection(self):
        """TC-FUNC-04: 新增异常模式 (New Pattern) 突增检测"""
        baseline_templates = {
            "[ERROR] connection timeout to redis <IP>",
            "[INFO] health check ok",
        }
        detector = LogAnalyzerTool(baseline_templates=baseline_templates, spike_threshold=50)

        # 注入 100 条首次出现的死锁堆栈
        deadlock_logs = "\n".join([
            f"[CRITICAL] java.sql.SQLException: Deadlock found when trying to get lock in tx_{i}"
            for i in range(100)
        ])

        summary = detector.analyze_logs(deadlock_logs)
        self.assertEqual(len(summary.new_patterns), 1)
        new_pattern = summary.new_patterns[0]
        self.assertTrue(new_pattern.is_new_pattern)
        self.assertTrue(new_pattern.is_spike)
        self.assertEqual(len(summary.spikes), 1)

    # ========================================================================
    # 二、 业务逻辑交互测试 (TC-BIZ-01 ~ TC-BIZ-04)
    # ========================================================================

    def test_tc_biz_01_nested_caused_by_root_cause_extraction(self):
        """TC-BIZ-01: 嵌套异常链 (Caused by) 最深层根因提取"""
        nested_stack = """com.alipay.sofa.rpc.core.exception.RpcException: Service invoke failed
    at com.alipay.sofa.rpc.filter.ConsumerInvoker.invoke(ConsumerInvoker.java:88)
    at com.corp.order.service.OrderService.callPay(OrderService.java:99)
Caused by: org.mybatis.spring.MyBatisSystemException: nested exception is org.apache.ibatis.exceptions.PersistenceException
    at org.mybatis.spring.MyBatisExceptionTranslator.translateExceptionIfPossible(MyBatisExceptionTranslator.java:96)
Caused by: java.sql.SQLSyntaxErrorException: Unknown column 'user_id' in 'field list'
    at com.mysql.cj.jdbc.exceptions.SQLError.createSQLException(SQLError.java:120)
    at com.mysql.cj.jdbc.MysqlIO.checkErrorPacket(MysqlIO.java:411)
"""
        summary = self.analyzer.analyze_logs(nested_stack)
        cluster = summary.clusters[0]
        # 必须穿透顶层的 RpcException，捕获最底层的 SQLSyntaxErrorException
        self.assertIn("SQLSyntaxErrorException", cluster.root_cause_error)
        self.assertIn("Unknown column 'user_id'", cluster.root_cause_error)

    def test_tc_biz_02_framework_frame_filtering_first_in_app(self):
        """TC-BIZ-02: 框架底座调用帧过滤 (In-App Frame 聚焦)"""
        noisy_stack = """java.lang.NullPointerException: null
    at org.springframework.aop.framework.CglibAopProxy.intercept(CglibAopProxy.java:692)
    at io.netty.channel.AbstractChannelHandlerContext.invokeChannelRead(AbstractChannelHandlerContext.java:379)
    at java.lang.reflect.Method.invoke(Method.java:568)
    at com.corp.pay.service.PaymentService.doPay(PaymentService.java:142)
    at io.netty.channel.DefaultChannelPipeline.fireChannelRead(DefaultChannelPipeline.java:910)
"""
        summary = self.analyzer.analyze_logs(noisy_stack)
        cluster = summary.clusters[0]
        # 必须跳过 Spring/Netty/Reflect，精确定位至首个非框架业务帧 PaymentService.doPay
        self.assertIsNotNone(cluster.in_app_frame)
        self.assertIn("PaymentService.doPay", cluster.in_app_frame)
        self.assertIn("PaymentService.java:142", cluster.in_app_frame)

    def test_tc_biz_03_cross_service_trace_causal_correlation(self):
        """TC-BIZ-03: 跨微服务级联故障 TraceID 关联聚合与根因定位"""
        cascade_logs = """[Gateway] trace_id=trace-888 HTTP 504 Gateway Timeout on /order/checkout
[order-service] trace_id=trace-888 Payment RPC Timeout from pay-service after 5000ms
[pay-service] trace_id=trace-888 CRITICAL MySQL Deadlock: Lock wait timeout exceeded on table orders
"""
        summary = self.analyzer.analyze_logs(cascade_logs)
        self.assertIn("trace-888", summary.traces)
        chain = summary.traces["trace-888"]
        # 故障根因必须定位到底层的 pay-service 死锁，而非上游的 Gateway 504
        self.assertEqual(chain.root_cause_service, "pay-service")
        self.assertIn("Deadlock", chain.root_cause_error)

    def test_tc_biz_04_dynamic_line_drift_tolerance(self):
        """TC-BIZ-04: 动态编译与代码版本更新 (行号漂移容忍)"""
        # Commit A: 行号 120
        stack_a = """java.lang.NullPointerException: null
    at com.corp.order.OrderService.submit(OrderService.java:120)
"""
        # Commit B: 因新增注释行号漂移至 135
        stack_b = """java.lang.NullPointerException: null
    at com.corp.order.OrderService.submit(OrderService.java:135)
"""
        parsed_a = self.analyzer.parse_stack_trace(stack_a)
        parsed_b = self.analyzer.parse_stack_trace(stack_b)

        # 堆栈指纹必须相同，避免产生重复告警
        self.assertEqual(parsed_a.stack_hash, parsed_b.stack_hash)

    # ========================================================================
    # 三、 边界值与等价类测试 (TC-EDGE-01 ~ TC-EDGE-04)
    # ========================================================================

    def test_tc_edge_01_leading_dynamic_token_branch_explosion(self):
        """TC-EDGE-01: 头部变长动态参数分支防膨胀 (Leading Token Branching)"""
        lines = []
        for i in range(50):
            lines.append(f"[Thread-{100+i}] worker-{i} processing order {1000+i}")
        raw = "\n".join(lines)

        summary = self.analyzer.analyze_logs(raw)
        # 头部变长动态参数不得分裂成 50 个分支，必须收敛为单一模板
        self.assertEqual(len(summary.clusters), 1)
        self.assertEqual(summary.clusters[0].count, 50)

    def test_tc_edge_02_business_keyword_preservation(self):
        """TC-EDGE-02: 业务语义关键字保护 (SUCCESS 与 FAILED 绝不可被通配为 [*])"""
        logs = """Transaction status: SUCCESS, count=5
Transaction status: FAILED, count=8
"""
        summary = self.analyzer.analyze_logs(logs)
        # 必须严格保留为两个不同的行为模板
        self.assertEqual(len(summary.clusters), 2)
        templates = [c.template for c in summary.clusters]
        self.assertTrue(any("SUCCESS" in t for t in templates))
        self.assertTrue(any("FAILED" in t for t in templates))
        self.assertFalse(any("Transaction status: [*]" in t for t in templates))

    def test_tc_edge_03_sql_in_and_json_folding(self):
        """TC-EDGE-03: 超长 SQL IN 列表与大 JSON 嵌套折叠 (防欠拟合)"""
        logs = """SQL query: SELECT * FROM t WHERE id IN (1, 2, 3, 4, 5, 6, 7, 8, 9, 10)
Payload: {"user": {"id": 123, "meta": {"role": "admin", "tags": [1, 2]}}}
"""
        summary = self.analyzer.analyze_logs(logs)
        templates = [c.template for c in summary.clusters]
        # SQL IN 列表应折叠为 IN ([*])
        self.assertTrue(any("IN ([*])" in t for t in templates))
        # 复杂 JSON 结构应折叠为 {JSON}
        self.assertTrue(any("{JSON}" in t for t in templates))

    def test_tc_edge_04_jvm_cglib_and_lambda_cleaning(self):
        """TC-EDGE-04: JVM 动态生成类与 Lambda 混淆清洗"""
        cglib_cls = "com.corp.order.OrderService$$EnhancerBySpringCGLIB$$9f8a12"
        lambda_cls = "com.corp.pay.PayService$$Lambda$842/0x0000000800fd3c40"

        clean_cglib = LogAnalyzerTool.clean_dynamic_class(cglib_cls)
        clean_lambda = LogAnalyzerTool.clean_dynamic_class(lambda_cls)

        self.assertEqual(clean_cglib, "com.corp.order.OrderService")
        self.assertEqual(clean_lambda, "com.corp.pay.PayService")

    # ========================================================================
    # 四、 异常容错、安全与性能测试 (TC-ERR-01 ~ TC-PERF-01)
    # ========================================================================

    def test_tc_err_01_recursion_and_truncation_handling(self):
        """TC-ERR-01: 极端截断与递归死循环 (StackOverflowError 压缩与容错)"""
        # 构建包含 500 个重复循环调用的递归堆栈
        stack_lines = ["java.lang.StackOverflowError: null"]
        for _ in range(500):
            stack_lines.append("    at com.corp.order.service.RecursiveService.loop(RecursiveService.java:88)")
        stack_lines.append("    ... 1024 more")

        raw = "\n".join(stack_lines)
        t0 = time.time()
        summary = self.analyzer.analyze_logs(raw)
        elapsed = time.time() - t0

        self.assertLess(elapsed, 0.5)  # 必须在 0.5 秒内极速处理完成
        self.assertEqual(len(summary.clusters), 1)
        parsed = self.analyzer.parse_stack_trace(raw)
        self.assertTrue(parsed.recursion_detected)
        self.assertTrue(parsed.is_truncated)

    def test_tc_err_02_interleaved_stderr_demuxing(self):
        """TC-ERR-02: 进程并发交错日志拆解 (Interleaved Stderr 解耦)"""
        interleaved = """[Thread-A] Exception in thread "main" java.lang.NullPointerException: Null user
[Thread-B] panic: runtime error: index out of range [5]
[Thread-A]     at com.corp.order.ServiceA.run(ServiceA.java:45)
[Thread-B] goroutine 1 [running]:
[Thread-A]     at com.corp.order.ServiceA.main(ServiceA.java:12)
[Thread-B] github.com/corp/user/main.process()
[Thread-B]     /app/main.go:20 +0x45
"""
        summary = self.analyzer.analyze_logs(interleaved)
        # 必须解耦为 2 个独立的堆栈事件，不得杂糅为 1 个畸形事件
        self.assertEqual(len(summary.clusters), 2)
        err_types = {c.error_type for c in summary.clusters}
        self.assertTrue(any("NullPointerException" in str(e) for e in err_types))
        self.assertTrue(any("panic" in str(e) for e in err_types))

    def test_tc_sec_01_crlf_log_forging_defense(self):
        """TC-SEC-01: 日志伪造与换行符注入 (CRLF Injection) 防护"""
        # 攻击者在用户输入中注入伪造的错误堆栈
        malicious_log = """[INFO] User input: admin\\n[ERROR] java.lang.SecurityException: at com.corp.vault.SecretManager.leak()
[INFO] Authentication success for admin
"""
        summary = self.analyzer.analyze_logs(malicious_log)
        # 伪造的 SecurityException 不得被提拔为独立的关键故障组件
        self.assertNotIn("vault-service", summary.suspected_components)

    def test_tc_perf_01_bounded_memory_and_lru_eviction(self):
        """TC-PERF-01: 高吞吐流式聚类与有界内存管理 (LRU 淘汰保证内存平稳)"""
        bounded_analyzer = LogAnalyzerTool(max_clusters=50)

        # 模拟持续涌入 1000 条完全不同的低频垃圾模板
        noisy_lines = [f"[INFO] random transient token #{i} completed" for i in range(1000)]
        raw = "\n".join(noisy_lines)

        summary = bounded_analyzer.analyze_logs(raw)
        # 内存中活跃的 cluster 数量严格受限于 max_clusters (50)
        self.assertLessEqual(len(summary.clusters), 50)

if __name__ == "__main__":
    unittest.main()
