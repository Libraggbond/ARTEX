---
name: web-honeypot-check
description: WEB 蜜罐识别（Heimdallr 规则 265 条，真实浏览器渲染检测 jsonp 探针/蜜罐 URL/JS 特征与攻击面指纹）。资产探测/指纹阶段对每个 web 目标运行一次；结果分"攻击面指纹"与"蜜罐特征"两类，命中蜜罐特征时按处置纪律处理。
---

# WEB 蜜罐识别（web-honeypot-check）

## 何时运行
- 资产探测/指纹阶段：对每个新发现的 web 目标（http/https）各运行一次，**在深入漏洞验证前完成**。
- 可疑复跑：目标行为可疑时（页面出现"漏洞确认/flag 提交"、凭据异常好用、响应与已知指纹矛盾）。

## 运行命令
```bash
CHROME=$(find /root/.cache/ms-playwright -name chrome -path "*chrome-linux*" 2>/dev/null | head -1)
/app/skills/web-honeypot-check/scripts/web-honeypot-check \
  --url <目标URL> --exec-path "$CHROME" --timeout 60
```
输出 JSON：`result.<host>.sresult[]` 每条 `{rule_type, category, content}`；`snotification` 为 jsonp 敏感域名请求计数。

## 结果解读（置信度分级）

| 信号 | 判定 |
| --- | --- |
| Type 3（蜜罐 URL 特征）/ Type 4（蜜罐 jsonp 域名）命中 | **蜜罐高置信** |
| Type 5（蜜罐 JS 特征）单条 | 低置信告警；多条累积升级 |
| snotification > 10 | 蜜罐实锤（正常业务站极少调用 10+ 敏感域名；个别调用按关联度人工判断） |
| Type 1/2（指纹嗅探） | **不是蜜罐**——攻击面指纹（Ueditor/Shiro/Struts2/Weblogic/Spring/IIS…），转漏洞检索线索 |

## 命中蜜罐后的处置纪律（必须遵守）
1. **立即记录**：判定与证据（命中的规则名、rule_type、jsonp 计数、URL）用 `record_fact` 写入任务图谱，资产标注「疑似蜜罐」+ 置信度。
2. **停止深入**：对该资产不再投入漏洞验证——蜜罐里的"漏洞"是假 flag，投入越深损失越大；相关已规划意图标记放弃并说明原因。
3. **不投放真实资产**：绝不输入真实凭据、客户数据、组织信息（蜜罐会采集攻击者指纹）；不加任何持久化。
4. **警惕连环蜜罐**：蜜罐常成片部署且页面引流内网其他"资产"——同 C 段/同特征目标按可疑处理，复跑本工具确认。
5. **检查已获凭据**：此前"破解"的凭据异常好用/是默认口令 → 视为可能被诱捕，相关"成果"降级为不可信。
6. **汇报**：向主 agent/用户文字报告判定+证据；授权报告中可写入"防御能力评估"章节（蜜罐部署位置与识别反馈对客户蓝队有价值）。
7. **例外**：任务目标本身是蜜罐评估/蓝队对抗演练时，按任务规则继续，不受上述限制。

## 注意
- 运行会触发蜜罐探针记录访问者 IP（本平台出口）——检测即暴露，属授权测试预期行为。
- 依赖容器内 playwright chromium（`--exec-path` 动态解析）。
- 覆盖不了非 HTTP 蜜罐（Redis/MySQL/SSH 蜜罐等）——这类靠协议行为判断，不在本工具范围。
