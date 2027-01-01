"use strict";
window.RelayRecords = (() => {
  const kinds = {model:"模型调用",quota:"额度查询",catalog:"模型目录",dot:"Dot",voice:"语音",connector:"连接器",connection:"长连接",account:"账号状态",other:"其他"};
  const outcomes = {success:"成功",updated:"已更新",connected:"握手成功",interrupted:"输出中断",denied:"访问受限",timeout:"超时",canceled:"已取消",probe:"常规探测",error:"异常"};
  const tones = {success:"ok",updated:"accent",connected:"accent",interrupted:"warn",denied:"err",timeout:"err",error:"err"};
  const products = {...productNames,work:"工作","web-chat":"Web 对话"};
  const endpoints = {
    chat_completions:"Chat Completions",responses:"Responses",conversation:"原生对话",websocket:"WebSocket 推理",
    cloud_ws:"云端任务 WS",compact:"上下文压缩",dot_messages:"助手消息",dot_live:"Dot 实时更新",generate_content:"生成内容",
    generate_chat:"生成对话",generate_code:"生成代码",messages:"Messages",count_tokens:"Token 计数",claude_completion:"Claude 对话",other:"其他接口"
  };
  const operations = {
    api_chat_completions:"Chat Completions",api_responses:"Responses",api_models:"Models",api_images_generations:"Images Generations",api_images_edits:"Images Edits",
    voice_wm:"语音通话 · WM",voice_sd:"语音通话 · Skydive",voice_wham:"语音通话 · WHAM",voice_dot:"Dot 语音",voice_realtime:"实时语音",
    skydive_probe:"Skydive 连通探测",webrtc_udp_relay:"Skydive UDP 媒体中继",tcp_relay:"中继 TCP 隧道",
    voice_transcribe:"语音转写",voice_list:"音色目录",voice_preview:"音色试听",voice_call_action:"语音通话操作",github_connections:"GitHub 连接",
    github_account:"GitHub 账号操作",environment_socket:"云环境握手",environment_register:"云环境注册",
    environment_create:"云环境创建",environment_status:"云环境状态",environment_validate:"云环境校验",
    codex_turn:"Codex WebSocket 推理",codex_cloud_turn:"Codex 云端推理",work_cloud_turn:"云端任务推理",feature_access:"功能可用性",pinned_items:"固定项目",file_library:"文件库",chatgpt_pets:"互动功能",cloud_executor:"云端执行器",cloud_environment_configs:"云端环境配置",cloud_rpc:"云端 RPC",chatgpt_home:"ChatGPT 首页",user_settings:"个人设置",
    workspace_recents:"最近工作区",oauth_token:"刷新授权",
    codex_prediction:"Codex 预测",codex_config:"Codex 配置",codex_bootstrap:"Codex 功能初始化",codex_search:"Codex 搜索",profile_pins:"个人资料置顶",profile_activity:"个人资料动态",
    client_initialize:"客户端初始化",account_settings:"账号设置",automations:"自动化任务",file_download:"文件下载",
    mcp_transport:"MCP 传输",site_icon:"站点图标",
    codex_compact:"上下文压缩",codex_images_generations:"Codex 生图",codex_images_edits:"Codex 改图",codex_notifications:"通知订阅",session_check:"登录状态",
    conversation_list:"会话列表",conversation_batch:"会话批量同步",conversation_init:"会话初始化",
    conversation_prepare:"对话预检",conversation_sync:"会话同步",
    email_change:"修改绑定邮箱",billing_request:"账单与订阅",health_check:"健康检查",client_assets:"应用资源",plugin_list:"插件目录",
    onboarding:"启动配置",composer_items:"输入栏配置",identity_factors:"身份验证",telemetry:"客户端统计",
    oauth_discovery:"授权服务发现",dot_read:"Dot 已读同步",dot_live:"Dot 实时更新",dot_assistants:"Dot 助手",
    dot_download:"Dot 附件下载",dot_upload:"Dot 附件上传",
    dot_rooms:"Dot 会话",dot_activity_header:"Dot 活动摘要",dot_activity_cursor:"浏览器活动位置",dot_messages:"助手消息",dot_sites:"Dot 站点",dot_executors:"执行器",
    dot_query:"Dot 查询",dot_request:"Dot 请求",connector_catalog:"连接器目录",connector_call:"工具调用",
    connector_callback:"授权回调",connector_auth:"授权请求",connector_request:"连接器请求",
    work_cloud_bootstrap:"云端工作初始化",work_cloud_tasks:"云端任务列表",work_cloud_task:"云端任务详情",
    work_cloud_subagent:"云端子代理详情",work_cloud_follow_up:"云端任务追问",work_cloud_cancel:"取消云端任务",
    work_cloud_archive:"云端任务归档",work_cloud_events:"云端任务事件流",
    claude_messages:"Claude Messages",claude_count_tokens:"Claude Token 计数",claude_completion:"Claude 对话",
    claude_usage:"Claude 额度查询",claude_account:"Claude 账号状态",
    claude_bootstrap:"Claude 工作区初始化",claude_verification:"会话验证",claude_plugins:"工作区插件列表",
    claude_login_requests:"待处理登录请求",claude_session:"Claude Code 会话",claude_session_watch:"Claude Code 会话订阅",
    claude_code_settings:"Claude Code 设置",claude_profile:"Claude 账号资料",claude_conversation:"Claude 会话",claude_mfa:"多因素验证设置",claude_privacy:"隐私授权",
    claude_repos:"仓库列表",claude_pr_settings:"拉取请求设置",claude_device:"远程设备登记",
    claude_referral:"邀请资格",claude_action:"客户端操作",claude_prepare_send:"发送准备"
  };
  const apiValidation = {
    api_instructions_limit:["系统提示词过长","系统提示词合计超过 1 MiB。请精简编程助手附加的项目规则、技能目录或运行环境说明。"],
    api_context_limit:["对话历史过长","该请求触发了旧版历史限制。新版已扩展编程助手上下文，可在原会话中重试。"],
    api_history_items_limit:["对话记录过多","每次 API 请求最多 4,096 条记录，工具调用与返回结果分别计数。请先压缩历史，再继续会话。"],
    api_history_bytes_limit:["工具或消息内容过大","消息与工具历史合计最多 8 MiB。请缩短较长的工具结果或压缩历史。"],
    request_too_large:["请求体过大","请求体超过大小限制。请减少附件或缩短上下文。"],
    invalid_content_type:["请求格式错误","请将 Content-Type 设为 application/json。"],
    unsupported_content_encoding:["请求压缩格式不支持","仅支持未压缩、gzip 或 zstd 请求体。请检查 Content-Encoding。"],
    api_body_read_failed:["请求读取失败","请确认客户端已发送完整请求，并检查网络连接。"],
    api_compression_invalid:["请求解压失败","请核对压缩算法和 Content-Encoding，或关闭请求压缩后重试。"],
    api_json_invalid:["JSON 格式无效","请发送一个完整的 JSON 对象，检查转义、括号和尾部内容。"],
    api_unknown_field:["包含不支持的字段","对照 API 接入文档检查请求参数。Responses 使用 input，Chat Completions 使用 messages。未向上游发送请求。"],
    api_field_type:["参数类型不匹配","请核对接口要求的字符串、数字、布尔值和数组类型。"],
    api_invalid_model:["模型标识无效","请从模型目录复制有效的模型 ID 并填写 model。"],
    api_state_unsupported:["会话参数不支持","请设置 store=false，移除 conversation、previous_response_id 和 background，再传入完整历史。"],
    api_input_invalid:["输入内容无效","请检查消息角色、内容分段和多模态输入格式。"],
    api_tool_definition:["工具定义无效","请检查工具名称、参数结构与 tool_choice，确保引用的工具已声明。"],
    api_tool_history:["工具历史不匹配","请逐一核对工具调用与返回结果的 ID，补齐缺项并移除重复项。不要重新执行已完成的工具。"],
    api_reasoning_invalid:["推理参数无效","请核对 reasoning.effort 和 reasoning_effort 是否一致。若不确定模型支持哪些档位，可省略这两个参数。"],
    api_option_invalid:["客户端参数不兼容","请检查 SDK 的可选参数，移除该接口不支持的选项。"],
    api_output_invalid:["输出参数无效","请检查响应格式、输出长度和详细程度设置。"],
    invalid_request_error:["请求参数无效","此记录没有具体的参数分类。请对照客户端错误核对请求格式、可选字段及工具历史。"],
    models_unavailable:["模型目录暂不可用","暂时无法读取工作模型目录，请稍后重试。"],
    subscription_unavailable:["订阅暂不可用","请检查订阅的状态。若无法确认历史归属，请从原会话继续或开启新会话。"],
    insufficient_quota:["订阅额度已用完","请等待额度重置，或使用其他可用订阅开启新会话。"],
    model_unavailable:["模型不可用","请在 API 接入页面重新选择当前账号可用的工作模型。"],
    effort_unavailable:["思考强度不可用","请选择模型支持的思考强度，或恢复默认值。"],
    service_tier_unavailable:["速度档位不可用","请选择模型支持的速度档位，或恢复默认值。"],
    web_session_in_use:["网页会话已占用","请先在原设备结束网页会话，或等当前会话释放后再试。"],
    unsupported_file_format:["文件格式不受支持","当前文件格式或内容无法解析，请改用受支持的文档、文本、图片或音频格式后重试。"]
  };
  const issues = {
    models_unavailable:["模型目录暂不可用","暂时无法读取模型目录，请稍后重试。"],
    subscription_unavailable:apiValidation.subscription_unavailable,
    insufficient_quota:apiValidation.insufficient_quota,
    claude_auth_locked:["上游账号授权已锁定","请联系管理员核对账号状态并重新授权。网关已停止转发，重复发送不会恢复授权。"],
    claude_circuit_open:["上游暂时不可用","服务连续失败，网关已暂停请求。请稍后核对服务状态再试。"],
    unsupported_messages_endpoint:["Messages 地址不匹配","请核对客户端选择的服务商和 API 地址。ChatGPT 网页地址不支持 /v1/messages。"],
    binding_changed:["订阅绑定已变更","请刷新订阅并核对密钥绑定。原会话及工具结果不能转到其他账号。"],
    account_unavailable:["独享账号不可用","请在用户中心核对绑定状态及独享权限。"],
    github_connection_conflict:["GitHub 连接状态冲突","请刷新 GitHub 连接状态，确认当前工作区和已有连接。若仍冲突，请提供请求编号。"],
    github_account_conflict:["GitHub 账号操作冲突","请先在原工作区核对已有连接和授权状态，避免重复提交账号操作。"],
    prediction_conflict:["Codex 预测请求冲突","请核对当前会话是否仍在处理上一项操作。此记录只反映预测请求，不代表模型或工具执行失败。"],
    telemetry_rejected:["客户端统计上报被拒绝","上游拒绝了客户端批量遥测事件，不影响模型对话、工具执行或额度计量，无需重试。"],
    connector_auth_required:["连接器授权未通过","请核对连接器当前授权状态，必要时从原应用重新发起授权。"],
    connector_forbidden:["连接器访问受限","请核对当前工作区、账号权限及连接器开关。"],
    connector_callback_missing:["连接器回调不可用","请从原应用重新发起授权，勿重复打开旧回调链接。"],
    connector_invalid_request:["连接器参数未通过校验","请从连接器设置重新发起授权，并核对应用的回调配置。"],
    managed_profile_unavailable:["本地资料无公开内容","当前设备的本地资料没有公开动态或置顶内容。此请求未访问上游账号。"],
    environment_auth_required:["环境认证未通过","请检查当前工作环境与设备登录状态，重新连接后再试。"],
    model_unavailable:["模型不可用","请在当前账号的模型目录中重新选择，确认所用接口支持该模型。"],
    model_output_too_small:["输出上限过低","请提高 max_output_tokens、max_completion_tokens 或 max_tokens 中已设置的那一项。"],
    model_parameter_rejected:["模型参数不受支持","请检查当前模型支持的可选参数和取值范围，逐项核对推理强度、采样、缓存和输出设置。"],
    model_tool_history:["工具调用记录不匹配","请核对每个工具调用与返回结果的编号，避免重复执行已完成的工具。"],
    model_tool_schema:["工具定义被拒绝","请核对工具类型、参数结构及工具选择设置。"],
    model_output_schema:["输出格式被拒绝","请检查结构化输出的 JSON Schema，或移除不受支持的输出格式。"],
    model_encrypted_history:["加密会话内容不可用","请回到原账号和原会话继续，或使用必要的上下文开启新会话。"],
    model_request_rejected:["模型请求被拒绝","请根据客户端的错误提示核对所选模型、消息结构、思考档位与工具历史。"],
    context_length_exceeded:["达到上下文上限","切换模型后，可用的上下文长度可能变化。请先压缩会话、减少附件或缩短输入，再次发送。"],
    unsupported_generate_endpoint:["接口不匹配","请将应用切换到 OpenAI 兼容模式，复制用户中心「API 接入」中的 Base URL。当前服务不支持 /api/generate。"],
    telemetry_method_rejected:["统计接口不支持 GET","该请求不属于模型调用。请检查客户端版本与统计上报方式。"],
    remote_enrollment_denied:["远程控制注册被拒绝","请检查工作区的远程控制权限与设备授权。不要重复提交注册。"],
    ws_connection_limit:["WebSocket 长连接达到时长上限","本轮连接已达到上游时限。请先核对原会话和工具执行结果，确认未完成后再重新连接。"],
    model_access_denied:["模型访问受限","请在当前账号的模型目录中核对授权，并确认工作区可用。"],
    compact_unavailable:["上下文压缩不可用","请检查当前接口是否支持上下文压缩。可保留必要信息再开启新会话。"],
    voice_sdp_rejected:["语音连接协商被拒绝","请刷新语音页面或更新客户端后重新呼叫。"],
    voice_parameters_rejected:["语音参数被拒绝","请切换到当前账号支持的音色，核对语音设置后重新呼叫。"],
    voice_handshake_rejected:["实时语音握手被拒绝","请检查语音授权与客户端版本，关闭旧通话后重新呼叫。"],
    voice_call_expired:["语音通话已失效","请结束旧通话并重新呼叫。"],
    invalid_upstream_sdp:["语音应答无效","服务未返回可用的媒体协商信息，请刷新后重新呼叫。"],
    invalid_ws_accept:["实时连接应答无效","请检查网络是否支持 WebSocket，再重新连接。"],
    upstream_voice_list_error:["音色目录读取失败","请检查账号语音权限，稍后刷新音色列表。"],
    audio_too_short:["录音时间过短","请等录音开始后再说话，确认麦克风有输入再提交。"],
    dot_read_rejected:["Dot 已读同步被拒绝","服务未接受本次已读时间。请重新拉取最新消息，核对已读状态。"],
    invalid_upstream_response:["上游响应格式异常","请刷新当前页面，核对操作结果后再试。"],
    invalid_file_id:["附件标识无效","请检查原消息中的附件是否可用。"],
    missing_download_url:["未返回附件地址","请刷新原会话后重新获取附件。"],
    invalid_download_url:["附件地址校验失败","请从原会话重新获取附件，勿使用无效的下载链接。"],
    blob_request_error:["附件下载请求失败","请在原会话刷新附件后再下载。"],
    blob_fetch_failed:["附件下载失败","请检查附件是否仍可访问，并从原会话重新获取下载链接。"],
    blob_too_large:["附件超出下载限制","请缩小文件或拆分后再次获取。"],
    image_upload_failed:["图片上传失败","请核对图片格式和大小，检查原会话中是否已上传。"],
    feature_disabled_for_shared_account:["共享账号未开通此功能","请联系管理员核对当前账号权限。"],
    destructive_action_blocked:["操作受保护","当前账号不允许此项更改，请联系管理员。"],
    email_change_blocked:["绑定邮箱受保护","托管账号不允许修改绑定邮箱。网关已拦截请求，未提交到上游。"],
    account_profile_mutation_blocked:["账号资料修改受限","托管账号禁止修改上游个人资料。此请求已在网关拦截。"],
    billing_portal_blocked:["账单管理受限","网关已拦截账单相关请求。如需核对套餐、到期时间或续期，请打开「我的订阅」。"],
    remote_control_enroll_blocked:["远程设备注册受限","请联系管理员核对设备注册权限。"],
    account_security_blocked:["账号安全设置受限","托管账号禁止修改 MFA、通行密钥或登录安全设置。此请求已在网关拦截。"],
    claude_duet_blocked:["协作共享功能受限","共享托管账号不支持开启或修改 Claude 协作共享（Duet）功能。"],
    claude_voice_webrtc_blocked:["实时语音通道受限","当前 Claude 实时语音 WebRTC 通道已在网关策略中禁用。"],
    remote_devices_blocked:["远程设备管理受限","共享托管账号不支持注册或管理远程设备。此请求已在网关拦截。"],
    third_party_oauth_blocked:["第三方 OAuth 授权受限","当前账号策略禁止发起第三方 OAuth 授权。如需开通请联系管理员。"],
    cch_offset_collision:["请求校验偏移冲突","请求体的系统块布局与计费校验偏移冲突。请检查客户端系统提示词格式后重试。"],
    invalid_request_path:["请求路径无效","请求路径包含不受支持的字符或非法编码，网关已拒绝转发。"],
    invalid_request_query:["请求参数无效","请求查询参数格式异常或包含非法控制字符，网关已拒绝转发。"],
    invalid_utf8:["请求编码无效","请求体包含无效的 UTF-8 字节序列，请确认客户端以标准 UTF-8 编码发送。"],
    invalid_json_structure:["JSON 结构无效","请求体超出 JSON 深度或节点数限制，或结构不合法，网关已拒绝转发。"],
    invalid_model:["模型名称无效","所选模型标识格式无效或不受当前服务商支持，请更换有效模型后重试。"],
    invalid_content_encoding:["压缩编码无效","请求体压缩数据损坏或与 Content-Encoding 不匹配，请关闭压缩或检查客户端后重试。"],
    oauth_denied:["OAuth 授权被拒绝","上游或网关策略拒绝了本次 OAuth 授权流程，请确认客户端及账号状态。"],
    official_client_required:["需使用官方受支持客户端","当前通道仅支持经网关托管的官方客户端接入，请使用官方客户端或兼容 API 地址。"],
    provider_mismatch:["服务商不匹配","当前绑定或密钥所属服务商与请求目标不一致，请核对接入配置。"],
    missing_upstream_credentials:["上游账号未完成授权","请联系管理员完成上游账号授权。"],
    upstream_server_error:["上游服务异常","上游服务暂不可用。请稍后重试，重试前确认工具是否已执行。"],
    account_in_maintenance:["账号正在初始化","维护结束后请重新检查账号状态。"],
    upstream_unavailable:["上游连接失败","请稍后再试。若反复失败，请管理员检查上游连通性。"],
    upstream_tls_error:["上游 TLS 连接失败","请管理员核对上游证书、设备时间及网络配置。"],
    upstream_read_error:["上游读取失败","请检查网络及原会话的最新结果，避免重复操作。"],
    upstream_write_error:["上游写入失败","请求发往上游时中断。请检查网络后重试，避免重复提交。"],
    upstream_connect_error:["上游隧道连接失败","建立上游连接隧道失败。请稍后重试，若反复失败请管理员检查出口代理。"],
    upstream_h2_error:["上游 HTTP/2 协议异常","与上游建立 HTTP/2 连接失败。请稍后重试。"],
    upstream_transport_error:["上游传输初始化失败","请管理员核对当前账号的代理与网络配置。"],
    upstream_timeout:["上游请求超时","等待上游响应超时。请先确认原操作是否已完成，再决定是否重试。"],
    upstream_invalid_json:["上游返回格式无效","上游服务返回了无法解析的数据。请稍后重试。"],
    upstream_rpc_error:["云端任务 RPC 异常","官方云端任务服务返回错误。请刷新任务状态后重试。"],
    cloud_env_unauthorized:["云端环境未授权","当前账号无权访问所选云端环境，网关已尝试自动切换默认环境但未能恢复。"],
    cloud_rpc_error:["云端环境 RPC 异常","官方云端环境服务返回错误，请刷新工作区状态后重试。"],
    unsupported_file_format:["文件格式不受支持","当前文件格式或内容无法解析，请改用受支持的文档、文本、图片或音频格式后重试。"],
    work_cloud_subagent_mismatch:["子代理归属不匹配","请求的子代理不属于当前云端任务，请刷新任务详情后再查看。"],
    turn_already_active:["云端任务执行中","当前云端任务仍有轮次正在运行，请等待完成或先停止当前轮次。"],
    task_not_found:["云端任务不存在","未找到该云端任务，可能已被删除或归档，请刷新任务列表。"],
    voice_preview_unavailable:["音色试听暂不可用","暂时无法获取音色试听音频，请稍后重试。"],
    chat_ownership_pin_failed:["会话归属记录失败","暂时无法保存会话与订阅的绑定关系，请稍后重试。"],
    upstream_decompress_error:["上游响应解压失败","请管理员核对上游响应和代理的压缩设置。"],
    unsupported_content_encoding:["上游响应编码不支持","请管理员检查上游 Content-Encoding 与代理的压缩设置。"],
    upstream_response_too_large:["上游响应过大","请缩小单次请求的结果范围后再试。"],
    overloaded_error:["上游服务繁忙","Anthropic 上游服务当前负载较高（HTTP 529），请稍后重试。"],
    rate_limit_error:["上游请求限流","已触发上游速率或额度窗口限制，请降低并发或等待重置后重试。"],
    authentication_error:["上游认证失败","上游令牌已失效或被拒绝，请管理员核对或重新授权账号。"],
    permission_error:["上游访问受限","当前上游账号无权执行该操作或访问所选模型，请核对套餐权限。"]
  };
  const clients = {
    "kimi-code-cli":"Kimi Code","codex-cli":"Codex CLI","codex-desktop":"Codex Desktop","mirasim":"Mirasim",
    "claude-code":"Claude Code","claude-cli":"Claude CLI","claude-desktop":"Claude Desktop","cursor":"Cursor","cline":"Cline","roo-code":"Roo Code",
    "opencode":"OpenCode","cherry-studio":"Cherry Studio","openclaw":"OpenClaw","pi":"Pi",
    "continue":"Continue","aider":"Aider","lobechat":"LobeChat","chatbox":"Chatbox",
    "nextchat":"NextChat","openai-python":"OpenAI Python","openai-js":"OpenAI JS",
    "openai-go":"OpenAI Go","python-http":"Python","node-http":"Node.js","go-http":"Go HTTP",
    "curl":"curl","browser":"浏览器","chatgpt-desktop":"ChatGPT 桌面端",
    "antigravity":"Antigravity","portal-web":"Web 端","mobile-web":"手机 Web",
    "api-client":"API 客户端","admin-test":"管理台测试"
  };
  function clientLabel(r){
    const raw = r.snapshot?.client;
    if (raw && Object.prototype.hasOwnProperty.call(clients, raw)) return clients[raw];
    if (r.product === "api" || r.device_id === "api") return "API 客户端";
    if (r.product === "web-chat" || r.product === "work" || r.device_id === "portal-web") return "Web 端";
    if (r.product === "codex") return r.endpoint === "websocket" ? "Codex Desktop" : "Codex";
    if (r.product === "cloudws") return r.device_id === "portal-web" ? "Web 端" : "Codex Cloud";
    if (r.product === "chatgpt") return "ChatGPT";
    if (r.product === "dots") return "Dot";
    if (r.product === "antigravity") return "Antigravity";
    if (r.product === "claude") return "Claude";
    return product(r);
  }
  const product = r => r.product==="wham" && voice(r) ? "WHAM" : products[r.product] || "其他";
  const endpoint = r => r.endpoint && r.endpoint!=="other" ? endpoints[r.endpoint] || "—" : operations[r.operation] || "—";
  const port = r => Number.isInteger(r.original_port) && r.original_port>0 && r.original_port<=65535 ? r.original_port : "—";
  const voice = r => r.kind==="voice" || r.operation?.startsWith("voice_");
  const kind = r => r.kind==="model" && ["work","web-chat"].includes(r.product) ? (r.product==="work"?"工作":"Web 对话") : kinds[r.kind] || "其他";
  const outcome = r => r.result==="interrupted" && r.snapshot?.stream_end==="output_limit" ? "达到输出上限" : outcomes[r.result] || "未记录";
  const requestedModel = r => String(r?.requested_model || r?.snapshot?.requested_model || "").trim();
  const responseModel = r => String(r?.response_model || r?.snapshot?.response_model || "").trim();
  // Match IsAutoModelValue for explicitly recorded aliases. Missing
  // observations must not imply either a model change or automatic routing.
  function modelSelection(r){
    const req=requestedModel(r).toLowerCase(), resp=responseModel(r).toLowerCase();
    if(!req || !resp || resp==="auto" || resp==="latest")return "";
    if(["auto","latest","gpt-5.4"].includes(req))return "auto";
    return req===resp?"matched":"changed";
  }
  const hasModelMismatch = r => modelSelection(r)==="changed";
  const autoSelected = r => modelSelection(r)==="auto";
  const effortNames = {auto:"自动",none:"关闭",minimal:"最低",low:"低",medium:"中",high:"高",xhigh:"极高",max:"极限",ultra:"Ultra",persistent:"持续"};
  const webEffortNames = {...effortNames,low:"轻度",max:"最高",ultra:"Pro"};
  const workEffortNames = {...effortNames,low:"轻度",medium:"标准",high:"深度",xhigh:"超高"};
  function effortName(r, value){
    // The same cloud transport also carries Codex turns. Only a recorded
    // Work operation identifies the web workspace on that transport.
    const work = r.product==="work" || (r.product==="cloudws" && r.operation==="work_cloud_turn");
    const names = work ? workEffortNames : r.product==="web-chat" ? webEffortNames : effortNames;
    return Object.hasOwn(names,value) ? names[value] : "未记录";
  }
  // Use only the recorded request. Model defaults can change after a turn.
  function requestFacts(r){
    const s=r.snapshot || {}, facts=[];
    if(r.subscription_label)facts.push(["订阅",r.subscription_label]);
    const req=requestedModel(r), resp=responseModel(r);
    if(req) facts.push(["请求模型",req]);
    if(resp) facts.push(["响应模型",resp]);
    if(!resp && r.model && req!==r.model) facts.push(["模型",r.model]);
    if(s.reasoning_effort) facts.push(["思考强度",effortName(r,s.reasoning_effort)]);
    if(s.stream!=null) facts.push(["输出方式",s.stream?"流式":"非流式"]);
    if(s.plan_type) facts.push(["订阅等级",typeof planLabel==="function"?planLabel(s.plan_type):s.plan_type]);
    if(s.request_body_ms>0) facts.push(["请求上传",durationText(s.request_body_ms)]);
    if(s.prepared_ms!=null) facts.push(["请求准备",durationText(s.prepared_ms)]);
    if(s.upstream_headers_ms!=null)facts.push(["回包等待",durationText(s.upstream_headers_ms)]);
    if(s.upstream_send_ms!=null)facts.push(["上游发送",durationText(s.upstream_send_ms)]);
    if(s.upstream_body_bytes!=null)facts.push(["上行体积",fmtNumber(s.upstream_body_bytes)+" B"]);
    if(s.upload_retry)facts.push(["上传恢复","首次正文未传完，已用原订阅再提交一次"]);
    const output=firstOutput(r);
    if(output!=null && output!==firstResponse(r) && output!==firstBodyText(r))
      facts.push(["首次输出耗时",durationText(output,useElapsedRate(r))]);
    return facts;
  }
  function displayModel(r){
    if(autoSelected(r))return `自动选模 · ${responseModel(r)}`;
    if(hasModelMismatch(r))return `${requestedModel(r)} → ${responseModel(r)}`;
    return responseModel(r) || r?.model || requestedModel(r);
  }
  function modelTooltip(r){
    if (hasModelMismatch(r)) return `请求模型: ${requestedModel(r)} → 响应模型: ${responseModel(r)}`;
    return displayModel(r) || "未知";
  }
  function modelInlineHTML(r, fallback = "未知"){
    if(autoSelected(r))return `<span class="rec-auto-model"><small>自动选模</small> ${esc(responseModel(r))}</span>`;
    if (!hasModelMismatch(r)) return esc(displayModel(r) || fallback);
    const req = requestedModel(r), resp = responseModel(r);
    return `<span class="rec-model-diff" title="${esc(modelTooltip(r))}"><span class="rec-model-req">${esc(req)}</span><span class="rec-model-arrow" aria-hidden="true">→</span><span class="rec-model-resp">${esc(resp)}</span></span>`;
  }
  const total = r => Number(r.input_tokens || 0) + Number(r.output_tokens || 0);
  const localEstimate = r => !r.snapshot?.provider_usage && r.usage_source!=="provider" && !total(r) && r.snapshot?.local_input_tokens>0 && r.snapshot?.local_output_tokens>0;
  const tokensOf = (r,key) => localEstimate(r)?r.snapshot["local_"+key]:r[key];
  const shownTotal = r => Number(tokensOf(r,"input_tokens")||0)+Number(tokensOf(r,"output_tokens")||0);
  const mark = r => localEstimate(r)?"≈":"";
  const validTiming = (r, v) => Number.isSafeInteger(v) && v >= 0 && v <= r.latency_ms ? v : null;
  const firstBodyText = r => validTiming(r, r.snapshot?.first_text_ms);
  const claudeTiming = r => r.product==="claude" || r.surface==="claude";
  const firstResponse = r => validTiming(r,r.snapshot?.first_response_ms);
  const firstOutput = r => validTiming(r,r.snapshot?.first_output_ms);
  const visibleRate = r => localEstimate(r) && !claudeTiming(r);
  function rateBasis(r){
    if(visibleRate(r)){
      const body=firstBodyText(r), response=firstResponse(r), duration=r.latency_ms-body;
      if(r.snapshot?.stream!==true || body==null || !Number.isSafeInteger(r.latency_ms) ||
          (response!=null && response>body) || (firstOutput(r)??0)>body ||
          duration<250 || duration*10<=r.latency_ms)return null;
      return {ms:duration,basis:"visible_after_first_text"};
    }
    if(r.snapshot?.stream===false || (claudeTiming(r)&&r.snapshot?.stream!==true))return null;
    if(useElapsedRate(r))return {ms:r.latency_ms,basis:"total_duration"};
    // Older provider records may only have an output or text timestamp.
    // Preserve their rate without relabeling either timestamp as a response.
    const times=[[firstResponse(r),"after_first_response"]];
    if(!claudeTiming(r))times.push([firstOutput(r),"after_first_output"],[firstBodyText(r),"after_first_text"]);
    const first=times.filter(([ms])=>ms!=null).sort((a,b)=>a[0]-b[0])[0];
    return first && r.latency_ms>first[0] ? {ms:r.latency_ms-first[0],basis:first[1]} : null;
  }
  // A buffered Claude stream can deliver the headers and most or all
  // output together. In the last tenth of the request the residual window
  // inflates the measured average by at least 10x. Preserve both raw times.
  function useElapsedRate(r){
    if(!claudeTiming(r) || r.snapshot?.stream!==true || !(tokensOf(r,"output_tokens")>0) ||
        !Number.isSafeInteger(r.latency_ms) || r.latency_ms<=0) return false;
    const first=firstResponse(r);
    return first!=null && (r.latency_ms-first)*10<=r.latency_ms;
  }
  function textRate(r) {
    const a=firstBodyText(r), b=validTiming(r,r.snapshot?.last_text_ms);
    const n=r.text_output_tokens;
    if (!isReport(r) || claudeTiming(r) || r.snapshot?.stream===false || a==null || b==null ||
        b-a<250 || !Number.isSafeInteger(n) || n<32 || n>r.output_tokens) return null;
    return +(1000*n/(b-a)).toFixed(2);
  }
  function tps(r) {
    const span=rateBasis(r), n=tokensOf(r,"output_tokens");
    return span && n>0 ? +(n*1000/span.ms).toFixed(2) : null;
  }
  function speed(r){
    const value=tps(r);
    return value==null?"—":(useElapsedRate(r)?"均 ":"")+mark(r)+value;
  }
  const durationText = (ms,precise=false) => ms==null?"—":ms>=1000?(ms/1000).toFixed(precise?3:2)+" s":ms+" ms";
  const elapsed = r => durationText(r.latency_ms,useElapsedRate(r));
  const firstTime = r => durationText(firstResponse(r),useElapsedRate(r));
  function elapsedRateNote(r){
    if(visibleRate(r)){
      const span=rateBasis(r);
      return span ? `正文 TPS 按约 ${fmtNumber(r.snapshot.local_output_tokens)} 个可见输出 Token ÷ 首正文后 ${fmtNumber(span.ms)} ms 估算。${firstResponse(r)==null?"":`首响应到首正文间隔 ${fmtNumber(firstBodyText(r)-firstResponse(r))} ms，不计入正文速度。`}`
        : "缺少有效首正文时间、非流式或正文区间过短，无法可靠估算正文 TPS。";
    }
    if(!useElapsedRate(r)){
      const basis=rateBasis(r)?.basis;
      return basis==="after_first_output"?"按首次输出后的时间计算。":basis==="after_first_text"?"按首正文后的时间计算。":"";
    }
    const gap=r.latency_ms-firstResponse(r);
    const reason=gap===0?"首响应与结束在同一毫秒内":`首响应距结束仅 ${gap} ms`;
    return `${reason}，无法可靠推算分段速度。全程均速按 ${fmtNumber(tokensOf(r,"output_tokens"))} 个输出 Token ÷ ${elapsed(r)} 计算。`;
  }
  const tierNames = {default:"标准",fast:"Fast",ultrafast:"Ultrafast",flex:"Flex",auto:"自动"};
  const tierSources = {upstream:"上游实报",request:"按请求估算",fallback:"已回退"};
  function tierName(raw) {
    const v = String(raw || "").trim().toLowerCase();
    if (v==="priority") return "fast";
    if (v==="standard") return "default";
    return Object.hasOwn(tierNames,v)?v:"";
  }
  function tierData(r) {
    const requested=tierName(r.requested_service_tier || r.snapshot?.requested_service_tier);
    const tier=tierName(r.service_tier || r.snapshot?.service_tier);
    const source=r.service_tier_source || r.snapshot?.service_tier_source;
    return {requested,tier,source:Object.hasOwn(tierSources,source)?source:""};
  }
  function multiplier(n) {
    return Number.isFinite(n) && n>0 ? fmtNumber(n)+"×" : "";
  }
  function creditText(n) {
    return Number.isFinite(n) && n>=0 ? n.toLocaleString("zh-CN",{maximumFractionDigits:8})+" 点" : "—";
  }
  function speedNote() {
    return "Relay 按请求档位估算，套餐内额度与购买点数分别列示。回执仅供核对，default 不能单独证明是否提速。实际扣除以官方账单为准。";
  }
  function priceDelta(n) {
    return n>0 ? "+"+usageMoney(n) : n<0 ? "−"+usageMoney(-n) : usageMoney(n);
  }
  function imageFacts(r) {
    if (r.estimated_usd==null || !/^gpt-image-/i.test(r.model||"")) return [];
    const image=r.snapshot?.image_input_tokens;
    const rows=[["图片型号",responseModel(r)||r.model]];
    if (Number.isSafeInteger(image) && image>=0 && image<=r.input_tokens) {
      rows.push(["文本输入",fmtNumber(r.input_tokens-image)+" Token"],["图片输入",fmtNumber(image)+" Token"]);
    } else if (r.image_estimate_upper_usd!=null) {
      rows.push(["输入未拆分","按文本输入估算，全部按图片输入时为上限"],["图片等效范围",usageMoney(r.estimated_usd)+" – "+usageMoney(r.image_estimate_upper_usd)]);
    }
    rows.push(["图片输出",fmtNumber(r.output_tokens)+" Token"]);
    if ((responseModel(r)||"").endsWith("-codex"))rows.push(["计价依据","按已核对的请求型号使用 API 参考价"]);
    return rows;
  }
  function tierFacts(r) {
    const {requested,tier,source}=tierData(r);
    if (!requested && !tier) return textRate(r)==null?[]:[["正文区间 TPS",textRate(r)+" Token/s"]];
    const facts=[];
    if (requested) facts.push(["请求档位",tierNames[requested]]);
    if (textRate(r)!=null) facts.push(["正文区间 TPS",textRate(r)+" Token/s"]);
    facts.push([source==="upstream"?"上游回执":"发送档位",source==="upstream" && tier==="default"?"default":tierNames[tier] || "未上报"]);
    if (source) facts.push(["档位来源",tierSources[source]]);
    if (!isReport(r)) return facts;
    const billing=tierName(r.billing_service_tier);
    if (billing) {
      facts.push(["计费档位",tierNames[billing]]);
      facts.push(["API 计费倍率",multiplier(r.billing_multiplier) || "未定价"]);
    }
    if (multiplier(r.included_multiplier)) {
      facts.push(["套餐内参考倍率",multiplier(r.included_multiplier)]);
      if(r.plan_equivalent_usd!=null)facts.push(["按套餐倍率折算",usageMoney(r.plan_equivalent_usd)]);
      if (r.included_tier) {
        if (r.standard_credits!=null) facts.push(["标准档点数",creditText(r.standard_credits)]);
        facts.push(["套餐内估算",r.included_credits==null?"缺少缓存明细":creditText(r.included_credits)]);
        if (multiplier(r.credit_multiplier)) {
          facts.push(["购买点数倍率",multiplier(r.credit_multiplier)]);
          if (r.purchased_credits!=null) facts.push(["使用购买点数时",creditText(r.purchased_credits)]);
        }
      }
    }
    if (r.estimated_usd!=null && r.standard_usd!=null) {
      facts.push(["标准档等效",usageMoney(r.standard_usd)]);
      if (r.tier_extra_usd!=null) facts.push(["档位差额",priceDelta(r.tier_extra_usd)]);
      facts.push(["API 等效金额",usageMoney(r.estimated_usd)]);
    }
    return facts;
  }
  function tierChip(r) {
    const {requested,tier,source}=tierData(r);
    if (!tier && !requested) return '<span class="muted" title="未记录速度档位">—</span>';
    const billing=isReport(r)?tierName(r.billing_service_tier):"";
    const key=billing || requested || tier;
    const rate=billing?multiplier(r.billing_multiplier):"";
    const tip=tierFacts(r).map(([k,v])=>k+" "+v).join(" · ");
    const name=tierNames[key];
    const label=rate?"API "+name+" "+rate:name+(!billing && requested?" 请求":"");
    const note=source==="fallback"?"已回退":source==="request"?"无档位回执":
      tier && tier!==key?"回执 "+(tier==="default"?"default":tierNames[tier]):"";
    const included=rate && multiplier(r.included_multiplier);
    const secondary=included?"套餐 "+included:"";
    const description=esc(tip+(billing?" · "+speedNote():""));
    const extra=[secondary,note?`<span class="rec-speed-changed">${esc(note)}</span>`:""].filter(Boolean).join(" ");
    return `<span class="rec-speed" title="${description}" aria-label="${description}"><span class="rec-tier rec-tier-${key}">${label}</span>${extra?`<small>${extra}</small>`:""}</span>`;
  }
  function tierTotals(t) {
    if (!t) return "";
    const images = t.image_unsplit_tokens ? `<span class="rec-plan-speed">图片输入未拆分 ${fmtNumber(t.image_unsplit_tokens)} Token · 暂按文本输入折算</span>` : "";
    if (!(t.fast_requests || t.ultrafast_requests || t.fast_selected_requests || t.ultrafast_selected_requests ||
        t.tier_changed_requests || t.tier_estimated_requests || t.tier_unpriced_requests || t.tier_extra_usd)) return images?`<div class="rec-tier-totals">${images}</div>`:"";
    const blocks=[];
    for(const key of ["fast","ultrafast"]) {
      const count=t[key+"_requests"] || 0, amount=t[key+"_usd"];
      const usd=count && Number.isFinite(amount) && (amount || !t.tier_unpriced_requests) ? " · "+esc(usageMoney(amount)) : "";
      const base=t[key+"_standard_usd"];
      const rate=base>0 && amount>0 ? " "+multiplier(amount/base) : "";
      blocks.push(`<span class="rec-tier-count" title="Relay 按原始请求档位计量。金额和加权 API 倍率仅含已定价用量。"><b class="rec-tier rec-tier-${key}">API · ${tierNames[key]}${rate}</b> 按请求 ${fmtNumber(count)} 次${usd}</span>`);
    }
    for(const key of ["fast","ultrafast"]) {
      const requests=t[key+"_included_requests"], base=t[key+"_standard_credits"], amount=t[key+"_included_credits"];
      if (!requests || !(base>0) || !(amount>0)) continue;
      blocks.push(`<span class="rec-plan-speed" title="仅统计有完整计量的加速请求，按标准档点数加权。套餐点数为参考估算。"><b>套餐估算 · ${tierNames[key]} ${multiplier(amount/base)}</b> · ${fmtNumber(requests)} 次 · ${esc(creditText(amount))}</span>`);
    }
    for (const key of ["fast","ultrafast"]) {
      const base=t[key+"_standard_credits"], paid=t[key+"_purchased_credits"];
      if (base>0 && paid>0) blocks.push(`<span class="rec-plan-speed"><b>购买点数 · ${tierNames[key]} ${multiplier(paid/base)}</b> · ${esc(creditText(paid))}</span>`);
    }
    if (images) blocks.push(images);
    if (!t.missing_plan_rates && t.estimated_usd>0) blocks.push(`<span title="已计价请求的标准档 API 等效金额，按套餐速度倍率重新折算。与 API 估价及购买点数分别展示。">按套餐倍率折算 <b>${esc(usageMoney(t.estimated_usd+(t.plan_adjustment_usd||0)))}</b></span>`);
    if (t.missing_speed_credits) blocks.push(`<span>${fmtNumber(t.missing_speed_credits)} 次缺少缓存明细，未估点数</span>`);
    if (t.tier_changed_requests) blocks.push(`<span class="rec-tier-missing">档位不一致 ${fmtNumber(t.tier_changed_requests)} 次</span>`);
    if (t.tier_estimated_requests) blocks.push(`<span>无档位回执 <b>${fmtNumber(t.tier_estimated_requests)} 次</b></span>`);
    if (t.standard_usd>0 && t.estimated_usd>0) {
      blocks.push(`<span>API 标准档等效 <b>${esc(usageMoney(t.standard_usd))}</b></span>`,
        `<span>档位差额 <b>${esc(priceDelta(t.tier_extra_usd || 0))}</b></span>`,
        `<span title="当前筛选内已计价请求的 API 等效金额 ÷ 同批请求按标准档计算的金额。未记录档位的旧请求沿用原价。">API 综合倍率 <b>${multiplier(t.estimated_usd/t.standard_usd)}</b></span>`);
    }
    if (t.tier_unpriced_requests) blocks.push(`<span class="rec-tier-missing">${fmtNumber(t.tier_unpriced_requests)} 次档位未定价</span>`);
    return `<div class="rec-tier-totals" aria-label="当前筛选范围内的速度档位统计">${blocks.join("")}</div>`;
  }
  const cost = n => n == null ? "未定价" : usageMoney(n);
  const code = r => r.snapshot?.http_status || r.status_code;
  const clockOptions = {hour:"2-digit",minute:"2-digit",second:"2-digit",hour12:false};
  const stampFormat = new Intl.DateTimeFormat("zh-CN",{year:"numeric",month:"numeric",day:"numeric",...clockOptions});
  const timeFormat = new Intl.DateTimeFormat("zh-CN",clockOptions);
  const dayFormat = new Intl.DateTimeFormat("zh-CN",{month:"2-digit",day:"2-digit"});
  const stamp = v => stampFormat.format(new Date(v));
  const shortTime = v => timeFormat.format(new Date(v));
  const day = v => dayFormat.format(new Date(v));
  const remaining = w => +quotaRemainingPct(w).toFixed(1)+"%";
  const windowName = w => ({review:"代码审查 ",additional:"附加 "}[w.kind] || "") + quotaWindowLabel(w.limit_window_seconds);
  const bar = w => `<span class="rec-quota"><progress aria-label="${esc(windowName(w))}剩余" class="quota-meter ${quotaRemainingPct(w)<20?"is-low":"is-high"}" value="${quotaRemainingPct(w)}" max="100"></progress>${remaining(w)}</span>`;
  const badge = r => `<span class="badge rec-outcome ${r.result==="error"&&r.status_code<500?"warn":tones[r.result] || ""}">${esc(outcome(r))}</span>`;
  const isReport = r => total(r)>0 || r.usage_source==="provider" || r.snapshot?.provider_usage===true;
  const metered = r => isReport(r) || localEstimate(r);
  const sourceLabel = r => isReport(r)?"上游实报":localEstimate(r)?"本地估算":r.kind==="model"&&!rejected(r)?"未上报":"非计量";
  function sourceBadge(r){
    const tone=isReport(r)?"reported":localEstimate(r)?"estimated":"plain";
    return `<span class="rec-source ${tone}">${sourceLabel(r)}</span>`;
  }
  // Historical counters remain available for comparison; reads use this input.
  function reportedInput(r){
    return cacheRateBase(r.input_tokens,r.cached_tokens);
  }
  function previousFields(r){
    const {previous_input_tokens:input,previous_output_tokens:output}=r.snapshot || {};
    const tokens=n=>Number.isSafeInteger(n) && n>=0 ? fmtNumber(n)+" Token" : "—";
    const fields=[["上轮总输入",tokens(input)],["上轮输出",tokens(output)],["上轮总量",tokens(previousTurnTotal(input,output))]];
    if(Number.isSafeInteger(r.snapshot?.previous_cached_tokens))fields.push(["上轮缓存读取",tokens(r.snapshot.previous_cached_tokens)]);
    const source=r.snapshot?.cache_baseline;
    const labels={
      api_parent:"同一历史的上一轮",api_receipt:"完整回执匹配的上一轮",api_repeat:"同一分组内的相同输入",parent_local:"同连接的父响应",
      parent_cross_ws:"跨连接的父响应",session_http:"同会话 HTTP 请求",session_restored:"已恢复的会话记录",
      session_same_ws:"同一 WebSocket 会话",session_cross_ws:"跨连接的会话记录",
      unmatched:"未匹配到可比记录",parent_unmatched:"未匹配到父响应",unobserved:"无法确定会话",prewarm:"预热请求",quality_probe:"降智检测独立任务",admin_test:"管理台单轮测试",image_generation:"图片生成请求"
    };
    if(Object.hasOwn(labels,source))fields.push(["上轮依据",labels[source]]);
    if(r.snapshot?.cache_hint_kind==="conflict")fields.push(["缓存分组","会话或分组标识冲突"]);
    return fields;
  }
  const cacheNotApplicable = r => r.cached_tokens==null && r.snapshot?.cache_baseline==="image_generation";
  function rowRate(r){
    if(r.cached_tokens==null) return cacheNotApplicable(r) ? "不适用" : "未上报";
    const base=reportedInput(r);
    return usagePercent(cacheRateRead(r.cached_tokens,base),base);
  }
  // A low whole-request percentage alone does not establish lost reuse.
  // Compare reported reads only with a measured, recent and comparable input.
  function cacheSignal(r){
    const n=reportedInput(r), read=r.cached_tokens, prev=r.snapshot?.previous_input_tokens;
    if(!n || read==null || read<0 || read>n || read>=n*.9)return "";
    if(r.snapshot?.cache_baseline==="quality_probe"&&prev==null)return "独立检测";
    if(r.snapshot?.cache_baseline==="admin_test"&&prev==null)return "单轮测试";
    if(r.snapshot?.cache_baseline==="prewarm")return "预热";
    if(n<1024)return "短输入";
    if(!Number.isSafeInteger(prev)||prev<=0)return "无可比上轮";
    if(n*100<prev*95)return "上下文缩短";
    if(read>=prev*.98)return "新增输入";
    const gap=r.snapshot?.previous_turn_gap_seconds;
    if(Number.isSafeInteger(gap)&&gap>=1800)return "长间隔";
    // Use the same two denominators and exclusive limits as diagnose.sql.
    if(prev>=4096 && read*2<Math.min(n,prev) && Number.isSafeInteger(gap) && gap>=0 && gap<120)return "复用偏低";
    return "";
  }
  function cacheCell(r,compact=false){
    const hint=cacheSignal(r);
    const label=hint?'<small class="rec-cache-note'+(hint==="复用偏低"?' rec-cache-review':'')+'" data-cache-reason="'+esc(hint)+'" aria-label="'+esc(hint)+'"></small>':'';
    return '<span class="rec-cache-rate" title="'+esc(cacheComparison(r))+'">'+esc(rowRate(r))+(compact&&hint!=="复用偏低"?"":label)+'</span>';
  }
  function cacheComparison(r){
    if(cacheNotApplicable(r))
      return "图片生成或编辑接口不返回提示缓存命中统计，用量按上游实报统计。";
    const input = reportedInput(r), read = r.cached_tokens, prior = r.snapshot?.previous_input_tokens;
    if(!input || !Number.isSafeInteger(read) || read<0 || read>input) return "";
    if(cacheSignal(r)==="独立检测")return "本次降智检测使用独立任务，没有可比上轮。缓存读取量和用量按上游实报统计。";
    if(cacheSignal(r)==="单轮测试")return "管理台单轮测试没有可比上轮。缓存读取量和用量按上游实报统计。";
    if(cacheSignal(r)==="复用偏低"){
      const evidence = r.snapshot.cache_baseline==="api_receipt" ? "已匹配完整回执和相同缓存分组，请核对上游实际复用情况。" :
        r.snapshot.cache_baseline==="api_parent" ? "已匹配同一历史和工具定义，请核对上游缓存与模型参数。" :
        r.snapshot.cache_baseline==="session_restored" ? "本地保留了上轮用量，恢复连接后仍以上游实际读取量为准。" :
        r.snapshot.cache_baseline==="session_cross_ws" ? "上轮来自同会话的另一条连接，本轮没有可核实的父响应。并行分支可能共用开头，请对照各自的后续读取量。" :
        "请核对上下文前缀、模型参数与工具变化。";
      const previous=r.snapshot.previous_cached_tokens;
      const delta=Number.isSafeInteger(previous)&&previous>=0&&previous<=prior
        ? "上轮实读 "+fmtNumber(previous)+" Token，本轮"+(read===previous?"持平":(read>previous?"增加 ":"减少 ")+fmtNumber(Math.abs(read-previous))+" Token")+"。"
        : "";
      return "复用偏低 · 两轮间隔"+(r.snapshot.previous_turn_gap_seconds===0?"不足 1 秒":" "+fmtNumber(r.snapshot.previous_turn_gap_seconds)+" 秒")+"，实读 "+fmtNumber(read)+" Token，不足上轮输入 "+fmtNumber(prior)+" 的一半。"+delta+evidence;
    }
    if(!read && (r.snapshot?.cache_write_tokens || 0)>0)
      return "本轮有缓存写入，写入量不计入读取命中率。";
    if(r.snapshot?.cache_baseline==="prewarm")
      return "连接预热的用量按实报保留，后续请求不会将它当作上一轮。";
    if(r.snapshot?.cache_hint_kind==="conflict" && prior==null)
      return "会话或缓存分组标识不一致或无效，未关联其他请求的用量。请核对客户端的会话设置。";
    if(!read && input<1024)
      return "本轮输入少于 1,024 Token，低于上游提示缓存最小阈值。";
    if(!read && r.snapshot?.cache_baseline==="parent_unmatched")
      return "未匹配到同一分支的父响应，无法比较上轮用量。上游本次实报缓存读取为 0。";
    if(!Number.isSafeInteger(prior) || prior<=0)
      return read<input*0.9 ? "没有匹配到可比上轮。请核对会话标识、开发者消息和工具定义是否保持一致。" : "";
    const gap = r.snapshot.previous_turn_gap_seconds;
    const idle = Number.isSafeInteger(gap) && gap>=60 && read<prior*0.9
      ? `距上轮结束约 ${fmtNumber(Math.floor(gap/60))} 分钟，请核对上游缓存保留时间。` : "";
    if(input<prior)
      return `本轮输入减少 ${fmtNumber(prior-input)} Token，请核对上下文压缩或历史裁剪。` + idle;
    if(!read && r.snapshot?.cache_baseline==="session_restored")
      return "已恢复本地会话用量记录。上游本轮未命中缓存，请核对输入前缀。" + idle;
    if(!read) return "本轮未读到上轮缓存，请核对会话标识和输入前缀。" + idle;
    if(input>prior && read>=prior*0.98 && read<input*0.9)
      return `本轮输入增加 ${fmtNumber(input-prior)} Token，缓存读取量接近或超过上轮输入。读取量相当于上轮输入的 ${(read / prior * 100).toFixed(2)}%。新增内容也计入本轮输入。`;
    if(input>=prior && prior>=4096 && read>0 && read<prior*0.5) {
      const span=Number.isSafeInteger(gap) && gap>0 && gap<60 ? `距上轮结束约 ${fmtNumber(gap)} 秒。` : idle;
      return `本轮缓存实读 ${fmtNumber(read)} Token，相当于上轮输入的 ${(100*read/prior).toFixed(2)}%。`+span+"已匹配上轮，仍需核对输入开头、工具定义或上游缓存是否变化。";
    }
    if(input===prior && read<prior*0.9) return "两轮输入量相同，实际只读取了 "+fmtNumber(read)+" 个缓存 Token。请核对输入前缀、工具定义和缓存保留时间。" + idle;
    if(input===prior) return idle;
    const delta = read-prior;
    const comparison = delta===0 ? "缓存读取量与上轮输入相同" : `缓存读取比上轮输入${delta>0?"多":"少"} ${fmtNumber(Math.abs(delta))} Token`;
    return `本轮输入增加 ${fmtNumber(input-prior)} Token，${comparison}。` + idle;
  }
  function cacheBreakdown(r){
    if(r.cached_tokens==null) return `<span class="muted">${cacheNotApplicable(r)?"不适用":"未上报"}</span>`;
    if(!(r.input_tokens>0)) return '<span class="muted">—（本轮无输入）</span>';
    const n=r.cached_tokens, base=reportedInput(r);
    if(!Number.isSafeInteger(n) || n<0 || n>r.input_tokens) return '<span class="muted">—（读取量无效）</span>';
    if(!base) return '<span class="muted">—（输入无效）</span>';
    const label=!n?"未命中":n===base?"全部命中":"部分命中";
    return `<span class="rec-cache${n?" is-hit":""}">${label} · ${esc(rowRate(r))}</span>`;
  }
  const rejected = r => r.product==="api" && r.kind==="model" && r.result==="error" && !metered(r) &&
    Object.prototype.hasOwnProperty.call(apiValidation,r.error) && (r.error!=="unsupported_content_encoding" || r.status_code===415);
  // Historical records may have only a sanitized operation and an HTTP status.
  // Keep those observations distinct from the gateway's explicit validation codes.
  function diagnosis(r){
    if(r.result==="canceled"){
      if(r.snapshot?.request_issue==="upload_canceled")return ["上传阶段已取消","请求体未读完，未向上游发送生成请求。请检查客户端取消操作或上传连接。"];
      if(r.operation==="codex_notifications")return ["通知订阅已取消","客户端关闭了本次订阅请求。若收不到通知，请先核对当前设备的通知状态，避免重复注册。"];
      if(r.operation==="telemetry")return ["统计上报已取消","本次客户端统计上传未结束。模型输出及计量请查看对应的模型调用记录。"];
      if(r.operation==="codex_turn")return ["Codex 推理已取消","本轮在完成前收到取消或连接关闭信号。已上报的用量保留，继续前请核对工具执行结果。"];
      if(r.operation==="codex_cloud_turn"||r.operation==="work_cloud_turn")return ["云端推理已取消","本轮在完成前收到取消或连接关闭信号。已上报的用量保留，继续前请核对工具执行结果。"];
      if(r.operation==="api_responses" && code(r)===200 && r.snapshot?.stream_end==="client_canceled"){
        const phase=r.snapshot.first_text_ms!=null?"已开始返回正文":r.snapshot.first_output_ms!=null?"已收到输出事件":"已收到响应头";
        return ["响应期间已取消",phase+"，随后客户端取消或断开。已上报用量保留，未自动重发。请先核对现有输出与工具执行结果。"];
      }
      if(code(r)===200 && r.kind==="model")return ["响应期间已取消","已收到 HTTP 200，客户端在响应期间断开。请核对已收到的内容及工具执行结果，已上报的用量仍会计入。"];
      return ["已取消","客户端已取消请求。"];
    }
    let issue=r.snapshot?.request_issue;
    // Older stream records have phase timings but no request_issue.
    if(!issue&&r.error==="upstream_stream_error"&&r.snapshot?.stream_end==="upstream_failed"){
      if(r.snapshot.first_text_ms!=null)issue="provider_after_text";
      else if(r.snapshot.first_output_ms!=null)issue="provider_after_output";
    }
    if(issue) {
      const detail={
        invalid_file_id:["附件标识缺失或冲突","未向上游发起下载。请从原会话重新打开附件，避免反复使用同一失效链接。"],
        large_upload_busy:["大请求并发已满","本次未发送到上游。请等已有的大请求完成，按 Retry-After 提示稍后重试。"],
        gateway_backoff:["上游网关返回 520","上游要求延后或停止重试。请先核对已有任务状态。"],
        gateway_unverified:["上游网关返回 520","无法确认请求是否已经执行。网关未自动重发，请核对已有任务和工具结果。"],
        gateway_remote_action:["上游网关返回 520","请求可能触发远程工具或已提交审批。为避免重复执行，网关未自动重发。"],
        gateway_retry_used:["上游网关返回 520","此前已尝试恢复，仍未收到有效响应。请先核对原任务及工具状态。"],
        reset_before_output:["HTTP/2 请求流被重置","上游在首次输出前重置了连接。请求可能已开始执行，请核对原任务后再决定是否重试。"],
        reset_after_output:["HTTP/2 请求流被重置","上游已开始输出，但没有收到完成事件。请先核对原任务及工具结果，避免重复提交。"],
        reset_after_text:["HTTP/2 请求流被重置","上游已返回部分正文。请先核对已收到的内容和工具结果，再从原会话继续。"],
        provider_before_output:["上游在输出前报告失败","未收到具体错误类别。请核对原请求状态后再决定是否重试。"],
        provider_after_output:["开始输出后上游报告失败","已收到模型输出事件，未确认本轮完成。请先检查工具执行记录，避免重复操作。"],
        provider_after_text:["返回部分正文后上游报告失败","请先核对已收到的正文和工具结果，再从原会话继续。"],
        retired_binding:["会话原绑定已变更","原记录不能自动迁移至新账号。请核对原绑定，或新建会话。"],
        device_mismatch:["当前设备选中了其他订阅","切回原订阅后再继续原会话，或在当前订阅新建会话。"],
        history_mismatch:["会话与历史归属不一致","请检查会话标识、原订阅和工具结果是否匹配。"],
        receipt_missing:["缺少上轮回执","当前会话没有绑定记录。请保留原会话标识和完整的助手回复。"],
        receipt_unpinned:["回执与原订阅未匹配","请核对原密钥、会话标识和历史内容，避免把旧对话发往其他订阅。"],
        history_no_parent:["缺少上轮输入","未能识别完整上轮，请使用原会话继续，或在指定订阅下开启新会话。"],
        unverified_history:["无法确认续接归属","请使用原会话标识并保留完整历史。新任务可以明确指定订阅。"],
        parent_unpinned:["未找到上轮归属","请携带原会话标识和完整历史，或在指定订阅下新建会话。"],
        parent_retired_binding:["上轮绑定已失效","请核对原订阅和会话归属。"],
        tools_unpinned:["无法确认工具调用归属","请用发起调用的原密钥提交完整工具结果，勿重复执行工具。"],
        tools_retired_binding:["工具调用的绑定已变更","请核对原订阅与工具执行结果，无需重新运行工具。"],
        tools_binding_mismatch:["工具结果与会话归属不同","请回到发起工具调用的原订阅和会话。"],
        empty_tool_output_id:["工具结果缺少调用编号","请保留原始调用编号后提交结果，勿重新执行工具。"],
        duplicate_tool_output:["工具结果重复","同一调用编号只提交一份结果。请核对输出内容和所属轮次，勿重新执行工具。"],
        missing_model:["缺少模型标识","请从 /v1/models 中选择当前订阅支持的模型。"],
        empty_input:["输入为空","请提供非空的 input 或 messages。"],
        empty_message_content:["消息内容为空","请检查末条消息和历史记录，补充有效的文本、附件或工具结果。未向上游提交。"],
        instructions_only_input:["缺少对话内容","只有系统或开发者指令，请补充用户问题或完整的工具调用记录。"],
        empty_prompt:["缺少图片提示词","请提供非空的 prompt。"],
        unsupported_reasoning_effort:["思考强度不可用","请按当前模型目录选择档位，或省略该参数。"],
        invalid_prompt:["上游拒绝了本轮输入","请检查提示内容和上下文。已收到的内容和用量保留。"],
        invalid_session:["会话标识无效","请核对会话请求头。同一会话应使用唯一且稳定的标识。"],
        service_tier_unavailable:["速度档位不可用","请核对当前订阅、模型与思考强度支持的速度档位。网关没有自动更换模型或档位。"],
        timeout:["订阅查询超时","请稍后刷新当前订阅和模型列表。"]
      };
      if(Object.hasOwn(detail,issue))return detail[issue];
    }
    if(r.result==="probe"){
      if(r.error==="telemetry_schema_drift"){
        const count=r.snapshot?.telemetry_tag_errors;
        const detail=Number.isSafeInteger(count)&&count>0?`本批有 ${fmtNumber(count)} 处事件类型不受支持。`:"上游拒绝了客户端上报的部分事件类型。";
        return ["统计事件格式不兼容",detail+"请检查客户端版本，避免原样重试。模型调用和用量请查看对应的推理记录。"];
      }
      const reason={
        automations:"上游未提供此自动化任务列表，保留原始 404。",
        mcp_transport:"上游不支持该读取方式，不能据此判断 MCP 工具调用结果。",
        oauth_discovery:"此发现地址未提供授权元数据，不等同于账号登录失败。",
        site_icon:"未找到站点图标，不影响模型请求。",
        environment_socket:"旧的云环境签名握手票据已过期，客户端将自动重新注册并连接。"
      };
      return ["常规探测",reason[r.operation] || "这是常规能力探测，未计为异常。"];
    }
    if(r.operation==="dot_activity_header" && r.status_code===404 && (!r.error || r.error==="http_404"))
      return ["Dot 活动摘要暂不可用","请核对当前订阅并刷新活动列表。此请求只读取摘要，请先查看原任务状态。"];
    if(r.operation==="dot_activity_cursor" && r.status_code===404)
      return ["浏览器活动位置未同步","当前会话未找到对应的浏览器活动。请刷新活动列表并核对会话，无需重发对话或重新执行命令。"];
    if(r.operation==="claude_session_watch" && r.status_code===410)
      return ["会话订阅已失效","请刷新会话列表并重新连接已有会话，避免重新提交任务。"];
    if(r.operation==="claude_session_watch" && r.status_code===400)
      return ["会话订阅参数被拒绝","请检查客户端版本并重新连接会话订阅。原任务的执行结果请在会话中核对。"];
    if(r.operation==="claude_code_settings" && r.status_code===404)
      return ["Claude Code 设置不可用","上游未返回当前工作区的远程设置。请检查工作区与配置权限，模型请求结果请单独查看。"];
    if(r.operation==="api_responses" && r.status_code===520)
      return ["上游网关返回 520",r.snapshot?.first_attempt_status===520?"一次重试后仍未收到有效响应。请稍后核对原任务及工具状态。":"未收到有效的模型响应。请核对后续记录和工具执行状态，避免重复提交。"];
    if(r.error==="upstream_response_too_large"){
      const reason={
        response_content_limit:"文本或工具参数累计超过 16 MiB",
        response_frame_limit:"单个响应数据块超过 52 MiB",
        response_stream_limit:"响应流累计数据超限",
        response_image_limit:"图片结果累计超过 48 MiB",
        response_index_limit:"输出项或分段编号超出范围",
        response_content_index_limit:"正文分段编号跳跃或超出范围",
        response_summary_index_limit:"推理摘要分段编号跳跃或超出范围"
      }[r.snapshot?.stream_end];
      if(reason || r.snapshot?.first_output_ms!=null)
        return [reason||"输出过程中达到响应限制","请保留已收到的内容，核对工具执行结果后缩小单次输出范围并分段继续。"];
    }
    if(r.error==="request_too_large" && ["api_responses","api_chat_completions"].includes(r.operation) && !r.snapshot?.stream_end){
      const cause=r.snapshot?.request_issue, max=r.operation==="api_responses"?"128 MiB":"64 MiB";
      if(cause==="zstd_window_limit")return ["解压窗口过大","请把 Zstandard 窗口调到 64 MiB 以内，再发送请求。"];
      const stage={content_length_limit:"声明的请求长度",body_limit:"实际上传的请求体",decoded_body_limit:"解压后的请求体"}[cause];
      const limit=stage?stage+"超过 "+max+"。":r.operation==="api_responses"?"旧版请求上限为 64 MiB，当前上限为 128 MiB。":"原始和解压后的请求分别限 64 MiB。";
      return ["请求体超过大小限制",limit+"请先压缩历史、缩短工具结果或减少附件，不要原样重试。"];
    }
    if(r.error==="audio_processing_unavailable")return ["音频处理暂不可用","上游暂时无法处理音频。请保留原始录音，核对任务状态后再继续。"];
    if(r.snapshot?.transport_failure==="upstream_eof"){
      if(r.operation==="telemetry")return ["统计连接提前结束","上游在确认接收前关闭连接。请查看独立的推理记录，无需重复上报。"];
      if(r.operation==="codex_turn" && r.snapshot?.stream_end==="connection_closed")
        return ["推理连接提前结束","上游在完成事件前断开，未收到 WebSocket 关闭码。请重新连接并核对原任务和工具结果，避免重复执行。"];
      if(["api_responses","api_chat_completions"].includes(r.operation) && r.snapshot.first_output_ms!=null){
        const phase=r.snapshot.first_text_ms!=null?"上游已经返回部分正文":"已收到输出事件，尚未确认正文";
        return ["上游连接提前结束",phase+"。未收到完整结束事件，请先核对原任务和工具执行结果，避免重复提交。"];
      }
      return ["上游连接提前结束","未确认请求是否已完成。请先核对已有结果，再决定是否继续。"];
    }
    if(r.snapshot?.transport_failure==="h2_protocol_reset" && ["api_responses","api_chat_completions"].includes(r.operation) &&
       r.snapshot.upstream_send_ms!=null && r.snapshot.upstream_headers_ms==null && r.snapshot.first_response_ms==null)
      return ["HTTP/2 协议重置","请求已写出，收到响应头前上游重置了请求流。无法确认是否执行，网关未自动重发。请先核对原任务和工具结果。"];
    if(r.snapshot?.transport_failure==="h2_protocol_reset" || r.snapshot?.transport_failure==="h2_stream_reset")
      return [r.snapshot.transport_failure==="h2_protocol_reset"?"HTTP/2 协议重置":"HTTP/2 请求流被重置", "未确认请求是否完成，请先核对已收到的输出和工具执行结果，避免重复提交。"];
    if(r.operation==="file_download"&&r.status_code===422)return ["文件下载参数被拒","请回到原会话重新获取附件链接。已保留下载失败记录，无需重发模型请求。"];
    if(r.snapshot?.transport_failure==="route_unreachable")return ["上游网络不可达","建立连接时未找到可用路由。请检查账号出口和网络连通性。"];
    if(r.snapshot?.transport_failure==="proxy_setup_timeout")return ["代理建连超时","未能通过当前账号的代理建立连接。请管理员检查代理线路。未切换其他出口。"];
    if(r.snapshot?.transport_failure==="h2_connection_lost")return r.operation==="telemetry"?
      ["统计连接中断","统计上报期间 HTTP/2 连接断开，未自动重发。无需重新发起模型调用。"]:
      ["HTTP/2 连接中断",r.snapshot?.http_status===200?"上游已开始响应，连接中断后未重放请求。请先核对已有输出，再决定是否续接。":"请核对原请求结果。新的请求将重新建立连接。"];
    if(r.operation==="telemetry" && r.status_code>=500 && /^http_5\d\d$/.test(r.error||""))return ["统计上报暂不可用","上游返回 HTTP "+r.status_code+"。请按上游提示稍后检查统计服务，无需重发模型请求。"];
    if(r.operation==="telemetry" && r.error==="upstream_unavailable")return ["统计上报连接失败","请检查网络和客户端版本。模型用量以独立的模型调用记录为准。"];
    if(r.product!=="claude" && r.error==="rate_limited")return ["请求暂时受限","请降低请求频率，按上游提示的等待时间重试。"];
    if(r.operation==="cloud_executor" && r.status_code===422 && (!r.error || r.error==="http_422"))
      return ["云端执行器请求未通过校验","请核对工作区、环境和请求参数，先查看原任务状态，避免重复提交。"];
    if(r.operation==="environment_register" && r.status_code===409 && (!r.error || r.error==="http_409"))
      return ["云环境注册冲突","请核对当前账号的已有环境和设备状态，避免重复注册。"];
    if(r.operation==="cloud_rpc" && r.status_code===400)
      return ["云端 RPC 请求被拒","请核对云端环境和客户端版本，先确认原任务状态，避免重复提交。"];
    if(r.operation==="cloud_rpc" && r.status_code>=500)
      return ["云端 RPC 服务暂不可用","上游云端接口返回临时错误（HTTP "+r.status_code+"）。请先核对原任务状态，稍后刷新，避免重复提交。"];
    if(r.operation==="feature_access" && r.status_code===403)
      return ["功能资格查询被拒绝","上游限制了本次功能查询。请核对账号的实际权限，不能据此认定模型调用失败或订阅已停用。"];
    if(r.operation==="chatgpt_home" && r.status_code===403 && (!r.error || r.error==="http_403"))
      return ["ChatGPT 首页访问受限","请在原浏览器确认登录状态和页面提示。模型接口的可用性请查看对应的推理记录。"];
    if(r.operation==="claude_profile" && r.status_code===403 && (!r.error || r.error==="http_403"))
      return ["账号资料操作受限","请核对工作区权限，托管账号不允许修改上游个人资料。"];
    if(r.operation==="claude_conversation" && r.error==="subscription_unavailable")
      return ["会话所属订阅不可用","请在原账号核对该会话及订阅状态。为保护会话数据，未改用其他账号执行操作。"];
    if(r.operation==="api_images_generations" && r.error==="api_input_invalid")
      return ["图片输入无效","请检查 prompt 是否为空，并核对图片生成请求的参数。"];
    if(r.operation==="api_responses" && r.error==="api_input_invalid")
      return ["输入内容无效","请提供非空 input，并核对消息角色、内容分段和多模态输入格式。"];
    if(r.operation==="api_responses" && r.error==="model_unavailable" && r.snapshot?.client==="mirasim")
      return ["模型不可用","请用原密钥查询 /v1/models，分别核对 Mirasim 的主模型和辅助模型。系统未替换所选模型。"];
    if(r.operation==="api_responses" && r.error==="model_unavailable" && r.snapshot?.client==="opencode")
      return ["模型不可用","请核对 /v1/models 和 OpenCode 的 model、small_model。辅助请求可能使用不同的模型。"];
    if(r.operation==="codex_turn" && r.error==="insufficient_quota")
      return ["订阅额度已用完","请等待额度重置，或在本地控制台确认切到其他订阅后新建任务。原任务不会自动重发。"];
    if(r.operation==="api_models" && r.error==="insufficient_quota")
      return ["订阅额度已用完","本次无法读取模型目录，请等待重置后再刷新。"];
    if(r.operation==="cloud_environment_configs" && r.status_code===400)
      return ["云端环境配置查询被拒","请核对工作区和环境筛选条件后刷新列表。此记录仅涉及环境查询，无需重新提交工作任务。"];
    if(r.result==="timeout" && r.operation==="cloud_executor")return ["云端执行器连接超时","请先确认云端任务状态，避免重复提交。"];
    if(r.result==="timeout" && ["pinned_items","plugin_list"].includes(r.operation))return [r.operation==="pinned_items"?"固定项目读取超时":"插件目录读取超时","当前账号的读取请求未能及时完成。请检查网络和代理后刷新列表。"];
    if(r.result==="timeout") return Object.prototype.hasOwnProperty.call(issues,r.error) ? issues[r.error] : ["请求超时","请检查服务状态后再试，先确认原操作是否已完成。"];
    if(r.result==="interrupted"){
      switch(r.snapshot?.stream_end){
        case "output_limit":return ["达到输出上限","本轮返回了不完整的结果。请保留已有输出，核对 max_output_tokens 和推理消耗后再继续。"];
        case "context_limit":return ["达到上下文上限","请先压缩或缩短上下文，再在原会话中继续。"];
        case "content_filter":return ["上游内容限制","上游按内容规则结束了本轮，已保留实际返回的用量。"];
        case "incomplete":return ["上游未完成","上游返回了未完成状态。请核对已收到的内容和工具执行结果。"];
        case "upstream_failed":return ["上游返回失败","模型服务报告本轮失败。请先核对工具执行结果，以免重复执行。"];
        case "upstream_reset":return ["上游响应流重置","未收到完整的结束事件。请核对已收到的内容和工具执行结果，避免重复执行。"];
        case "connection_closed":
          if(r.operation==="codex_turn"){
            const s=r.snapshot;
            if(s.ws_close_code===1012)return ["上游服务重启","WebSocket 1012 表示服务重启。请重新连接并先核对原会话和工具执行结果，避免重复提交。"];
            if(s.ws_close_code)
              return ["推理期间连接关闭","上游在完成前关闭了连接（WebSocket "+s.ws_close_code+"）。请核对已收到的内容和工具执行结果，避免重复执行。"];
            if(s.first_response_ms!=null || s.first_output_ms!=null || s.first_text_ms!=null)
              return ["推理期间连接关闭","已收到部分事件，未收到完成事件。请核对原会话和工具执行结果，避免重复执行。"];
            return ["连接关闭，未记录首响应","请先确认原任务状态，再重新连接。网关不会自动重放本轮请求。"];
          }
          return ["连接提前关闭","未收到本轮完成事件。请核对原会话和工具结果。"];
        case "superseded":return ["未确认完成","后续请求已到达，未能确认上一轮的结束状态。"];
      }
      if(r.operation==="codex_turn")return ["Codex 推理中断","WebSocket 推理未成功结束，收到用量不代表输出已完成。请先核对原会话和工具结果，避免重复执行。"];
      if(r.operation==="codex_cloud_turn"||r.operation==="work_cloud_turn")return ["云端推理中断","WebSocket 推理未成功结束，收到用量不代表输出已完成。请先核对原会话和工具结果，避免重复执行。"];
      if(r.operation==="dot_live")return ["Dot 实时更新中断","连接已开始但未正常结束。请刷新原会话，核对消息与任务进度。"];
      if(r.error==="http_200")return ["响应处理异常","历史记录中 HTTP 返回 200，但处理过程标记为异常。请核对原操作结果。"];
      return ["输出中断","响应流未完整结束。请检查已有输出及工具执行结果，再决定是否继续。"];
    }
    if(!["error","denied"].includes(r.result))return;
    if(rejected(r))return apiValidation[r.error];
    if(r.operation==="environment_socket" && r.status_code===401 && (!r.error||r.error==="environment_auth_required"))
      return ["环境认证未通过","云环境握手被拒绝。请在原设备重新注册环境后连接，勿复用旧的签名链接。若已自动重连，请核对后续握手。"];
    if(Object.prototype.hasOwnProperty.call(issues,r.error))return issues[r.error];
    const status=r.status_code, op=r.operation;
    if(r.product==="chatgpt" && op==="claude_messages" && status===405)return issues.unsupported_messages_endpoint;
    if(r.product==="claude"){
      if(status===429)return ["请求暂时受限","请按上游提示的时间重试。仅凭此状态无法确定订阅额度是否用完。"];
      if(status===401 && (op==="claude_session" || op==="claude_session_watch"))return ["会话授权失效","请在原客户端核对登录状态及会话所属工作区，避免重复提交任务。"];
      if(status===401 && op==="claude_messages")return ["上游推理授权未通过","请联系管理员核对当前订阅的授权状态，授权恢复后再发送。"];
      if(status===401 && (op==="claude_account" || op==="claude_profile"))return ["上游账号授权失效","Claude 账号凭据已失效或被上游拒绝，请联系管理员核对账号状态并重新授权。"];
      if(status===403 && op==="claude_verification")return ["会话验证未通过","请在原客户端完成账号验证，确认登录状态后重试。"];
      if(status===401 && op==="claude_repos")
        return ["仓库授权未通过","请检查当前工作区的代码托管授权。此请求只读取仓库列表。"];
      if(status===403 && ["claude_device","claude_action","claude_pr_settings","claude_account","claude_bootstrap","claude_plugins"].includes(op))
        return [operations[op]+"受限","上游拒绝了此操作。请先核对工作区权限和已有操作结果，避免重复提交。"];
      if(r.error==="http_401")
        return ["Claude 授权未通过","请由管理员核对登录状态和授权有效期。仅凭 401 无法认定账号被封禁。"];
      if(r.error==="http_403")
        return ["Claude 拒绝了当前操作","请核对当前工作区和功能权限。仅凭 403 无法认定账号被封禁，请在订阅详情查看计时状态。"];
      if(status===404 && op==="claude_prepare_send")return ["发送准备接口不可用","请在原会话核对消息是否已发送，再检查客户端版本和上游可用性。"];
      if(status===404 && ["claude_mfa","claude_privacy","claude_referral","claude_login_requests"].includes(op))
        return [operations[op]+"不可用","上游未返回这项数据。请在原应用中确认该功能是否可用，模型调用结果可在用量记录中单独查看。"];
    }
    if(status===429)return ["请求过于频繁","请降低并发并等待服务恢复后重试。"];
    if(status===529)return ["上游服务繁忙","上游服务当前过载（HTTP 529），请稍后重试。"];
    if(status===200)return [op==="dot_live"?"Dot 实时更新异常":"响应处理异常","HTTP 已返回成功状态，但记录中仍有异常。请核对最新结果，避免重复提交。"];
    if(op==="work_cloud_subagent" && status===403)return issues.work_cloud_subagent_mismatch;
    if(op==="github_connections" && status===409)return issues.github_connection_conflict;
    if(op==="github_account" && status===409)return issues.github_account_conflict;
    if(status===404 && (op==="profile_pins" || op==="profile_activity"))
      return ["个人资料内容不可用","没有找到该资料页的动态或置顶内容。请在原应用中核对资料地址。"];
    if(op==="codex_search" && status>=500)return ["Codex 搜索暂不可用","上游未返回搜索结果。请稍后重新搜索，无需重新提交整轮对话。"];
    if(op==="codex_prediction" && status===409)return issues.prediction_conflict;
    if(op==="codex_prediction" && status>=500)return ["Codex 预测服务暂不可用","上游预测接口返回异常或超时，不影响模型对话、工具执行或额度计量，无需重试。"];
    if(op==="conversation_sync" && status===404)return ["会话记录未找到","上游未找到该会话（可能已删除、归档或尚未同步），不影响当前模型调用，请刷新会话列表核对。"];
    if(op==="file_library" && status===404)return ["文件不存在或已失效","上游文件库中未找到该文件（可能已删除或过期），不影响模型对话，请刷新后核对。"];
    if(op==="chatgpt_pets" && status===400)return ["互动功能请求被拒绝","上游拒绝了本次辅助功能请求，不影响模型对话与额度计量。"];
    if(op==="codex_config" && status===400)return ["Codex 配置参数被拒绝","请核对客户端版本和工作区配置后刷新配置。"];
    if(op==="codex_bootstrap" && status===405)return ["功能初始化方式不受支持","请核对客户端版本和该接口使用的请求方法。"];
    if(op==="telemetry" && status===400)return ["客户端统计上报被拒绝","请核对客户端版本与事件格式，无需因此重新发起模型调用。"];
    if((op==="client_initialize"||op==="account_settings") && status===401)return [operations[op]+"认证未通过","请核对设备登录状态和当前账号的工作区授权。"];
    if(r.product==="envregistry" && status===401)return issues.environment_auth_required;
    if(op==="codex_compact" && status===404)return issues.compact_unavailable;
    if(op==="dot_read" && status===422)return issues.dot_read_rejected;
    if(op==="connector_callback" && status===404)return issues.connector_callback_missing;
    if(op==="connector_auth" && status===422)return issues.connector_invalid_request;
    if(r.kind==="connector" && status===401)return issues.connector_auth_required;
    if(r.kind==="connector" && status===403)return issues.connector_forbidden;
    if(voice(r)){
      if(status===403||status===401)return ["语音访问受限","请核对语音功能授权和当前通话是否仍然有效。"];
      if(status===400)return ["语音请求被拒绝","请检查当前音色、通话权限和客户端版本，再重新呼叫。旧记录无法确认具体参数。"];
      if(status===404)return ["语音通道未找到","请关闭过期会话，重新发起通话并确认服务可用。"];
      if(status>=500)return ["语音服务暂不可用","请稍后重新呼叫，确认当前网络支持实时连接。"];
    }
    if(r.kind==="catalog"){
      if(status===401||status===403)return ["模型目录访问受限","请核对账号和工作区的模型目录权限。"];
      if(status===400)return ["模型目录参数被拒绝","请检查客户端版本和模型目录请求参数。"];
      return ["模型目录暂不可用","请稍后刷新当前账号的模型目录。"];
    }
    if(r.kind==="model" && status===403)return issues.model_access_denied;
    if(r.kind==="model" && status===400)return issues.model_request_rejected;
    if(op==="identity_factors" && status===403)return ["生物识别设置受限","当前账号无法读取生物识别验证方式。请在原账号安全设置核对可用的身份验证方式。"];
    if(op==="oauth_token" && (status===401 || status===403))return ["授权令牌不可用","请从原客户端重新登录。不要重用过期的刷新凭据。"];
    if(op==="session_check" && r.result==="denied")return ["网页登录状态无效","请重新登录，并确认账号与所选工作区仍然有效。"];
    if(op==="codex_notifications")return ["通知订阅失败","请检查系统通知权限和网络，先核对已登记的设备再决定是否重试。"];
    if(op==="mcp_transport")return ["MCP 传输失败","请检查连接器授权和 MCP 服务状态。执行工具前请先核对上一次的返回结果。"];
    if(op==="conversation_batch")return ["会话同步未完成","重新打开列表核对会话状态，请勿重复提交同一批操作。"];
    if(op==="automations")return ["自动化任务读取失败","请稍后刷新任务列表。创建、修改和执行记录请在对应任务中单独核对。"];
    if(op==="plugin_list" && status===400)return ["插件目录参数不兼容","请更新客户端，重新选择工作区并刷新插件目录。"];
    if(op==="telemetry")return ["客户端统计上报失败","请检查网络和客户端版本。模型用量以独立的模型调用记录为准。"];
    if(r.kind==="quota" && status>=500)return ["额度同步失败","上游暂时未返回可用额度。请在订阅与额度中刷新，历史额度不代表当前余额。"];
    if(op==="health_check")return ["健康检查失败","请核对服务入口、访问权限和客户端配置。"];
    if(op==="client_assets")return ["应用资源加载失败","请刷新应用或更新客户端后再试。"];
    if(op==="billing_request")return ["账单请求未完成","请在原平台核对账单状态与权限，避免重复操作。"];
    if(op==="oauth_discovery")return ["授权服务发现失败","请检查连接器服务可用性和网络连接。"];
    if(r.result==="denied")return [status===401?"身份验证未通过":"访问受限","请核对账号登录状态与当前操作权限。"];
    if(r.kind==="dot")return [(operations[op]||"Dot 请求")+"失败","请刷新助手和会话状态，检查原消息或任务是否已经提交。"];
    if(r.product==="api" && status>=500)return ["API 服务暂不可用","请核对原请求结果，确认是否已执行工具后再决定是否重试。"];
    if(op && operations[op])return [operations[op]+"失败","请检查当前服务状态并核对客户端返回的错误，排查时提供请求编号。"];
    if(status>=500)return ["服务暂不可用","请核对原操作结果和服务状态，避免重复操作。"];
    return [kind(r)+"请求失败","请核对客户端返回的错误，排查时提供请求编号。"];
  }
  function summary(r){
    const s = r.snapshot || {};
    const issue=diagnosis(r);
    const modelText = displayModel(r);
    if(s.upload_retry && ["success","updated"].includes(r.result))return "首次上传中断 · 已恢复";
    if(s.read_timeout_retry && ["success","updated"].includes(r.result))return "首次等待响应头超时 · 已恢复";
    if(s.first_attempt_status && ["success","updated"].includes(r.result))return "首次 HTTP "+s.first_attempt_status+" · 已恢复";
    if (metered(r)) return [modelText,mark(r)+tokenCount(shownTotal(r))+" Token" + (localEstimate(r)?"（本地估算）":""),issue?.[0]].filter(Boolean).join(" · ");
    if (issue) return [issue[0],r.status_code && "HTTP "+r.status_code].filter(Boolean).join(" · ");
    if (voice(r) || r.kind==="other" && operations[r.operation])return operations[r.operation]||kind(r);
    switch(r.kind){
      case "model": return (modelText || product(r))+" · 未上报用量";
      case "catalog": return s.model_count != null ? `返回 ${s.model_count} 个模型` : "模型数量未记录";
      case "quota": return s.windows?.length ? windowName(s.windows[0])+"剩余 "+remaining(s.windows[0]) : "未记录额度快照";
      case "account": return s.plan_type ? "订阅 · "+(typeof planLabel === "function" ? planLabel(s.plan_type) : s.plan_type) : "账号状态查询";
      case "dot": case "connector": return operations[r.operation] || kind(r)+" 请求";
      case "connection": return outcome(r);
      default: return product(r);
    }
  }
  function summaryHTML(r){
    if (!hasModelMismatch(r) && !autoSelected(r)) return esc(summary(r));
    const s = r.snapshot || {};
    const issue = diagnosis(r);
    if ((s.upload_retry || s.read_timeout_retry || s.first_attempt_status) && ["success","updated"].includes(r.result)) return esc(summary(r));
    if (metered(r)) {
      const rest = [mark(r)+tokenCount(shownTotal(r))+" Token" + (localEstimate(r)?"（本地估算）":""), issue?.[0]].filter(Boolean).join(" · ");
      return `<span class="rec-summary-line">${modelInlineHTML(r)}${rest ? `<span class="rec-summary-tail">· ${esc(rest)}</span>` : ""}</span>`;
    }
    if (!issue && !voice(r) && r.kind === "model") {
      return `<span class="rec-summary-line">${modelInlineHTML(r)}<span class="rec-summary-tail">· 未上报用量</span></span>`;
    }
    return esc(summary(r));
  }
  function pair(label,value){
    return `<div class="rec-kv"><dt>${esc(label)}</dt><dd>${esc(value)}</dd></div>`;
  }
  function cacheWrites(r){
    const writes = r.snapshot?.cache_write_tokens;
    return Number.isSafeInteger(writes) && writes>0 && writes<=r.input_tokens-(r.cached_tokens||0) ? writes : 0;
  }
  function composition(r){
    const n = total(r), split = r.cached_tokens != null;
    if(!n)return "";
    const writes=cacheWrites(r);
    const start = (r.input_tokens-(r.cached_tokens || 0)-writes)/n*100, end = r.input_tokens/n*100;
    const afterRead = end - writes/n*100;
    return `<svg class="rec-mix" role="img" aria-label="输入${split?"、缓存读取":""}与输出构成" viewBox="0 0 100 1" preserveAspectRatio="none"><rect width="${start}" height="1" fill="var(--solid)"/><rect x="${start}" width="${Math.max(0,afterRead-start)}" height="1" fill="var(--rec-teal)"/>${writes?`<rect x="${afterRead}" width="${end-afterRead}" height="1" fill="#d99a32"/>`:""}<rect x="${end}" width="${100-end}" height="1" fill="var(--rec-violet)"/></svg>`;
  }
  function outputParts(r) {
    if (localEstimate(r) || !Number.isSafeInteger(r.reasoning_output_tokens) || !Number.isSafeInteger(r.text_output_tokens) ||
        r.reasoning_output_tokens<0 || r.text_output_tokens<0 || r.reasoning_output_tokens+r.text_output_tokens!==r.output_tokens) return null;
    return [r.reasoning_output_tokens,r.text_output_tokens];
  }
  function outputDetail(r) {
    const split=outputParts(r);
    if (!split) return r.output_tokens>0?'<p class="muted rec-split-note">上游未提供有效的思考与正文分项，仅记录总输出。</p>':"";
    return `<p class="rec-split-note"><strong>思考 ${fmtNumber(split[0])}</strong> · <strong>正文 ${fmtNumber(split[1])}</strong> Token <span class="muted">正文按总输出扣除思考计算，可能包含工具参数和格式标记。两项已计入总输出。</span></p>`;
  }
  function feeItems(r){
    const writes=cacheWrites(r);
    const parts = [
      [r.cached_tokens == null && !writes ? "输入" : "普通输入",r.input_tokens-(r.cached_tokens || 0)-writes,r.input_usd],
      ["缓存读取",r.cached_tokens,r.cache_usd,!!r.input_tokens],
      ["输出",r.output_tokens,r.output_usd],
      ...(writes?[["缓存写入",writes,r.cache_write_usd]]:[])
    ];
    return `<div class="rec-fees">${parts.map(([name,tokens,amount,applicable=true])=>`<span><i></i>${name}<b>${tokens == null ? (name==="缓存读取" && cacheNotApplicable(r) ? "不适用" : "未上报") : fmtNumber(tokens)}</b><small>${tokens == null || !applicable ? "—" : cost(amount)}</small></span>`).join("")}</div>`;
  }
  function priceNotes(r){
    if (r.estimated_usd == null) return '<small class="muted">模型或档位未定价，未计入等效金额。</small>';
    if (r.cached_tokens == null) return cacheNotApplicable(r)
      ? '<small class="muted">图片接口不适用提示缓存读取，按输入与输出参考价估算。</small>'
      : '<small class="muted">未上报读取量，未分类的输入按普通单价估算。</small>';
    return r.saved_usd == null ? "" : `<span class="rec-saved">节省 ${usageMoney(r.saved_usd)}</span>`;
  }
  function detail(r,admin){
    const s = r.snapshot || {}, parts = [];
    const issue = diagnosis(r);
    if (issue) parts.push(`<div class="rec-notice ${tones[r.result] || ""}">${icon(tones[r.result]?"alert":"activity",16)}<div><strong>${esc(issue[0])}</strong>${esc(issue[1])}</div></div>`);
    const meta = [pair("HTTP 响应",code(r) || "未记录"),pair(r.kind==="connection"?"握手耗时":"处理耗时",elapsed(r))];
    for (const [k,v] of tierFacts(r)) meta.push(pair(k,v));
    if(r.long_context)meta.push(pair("计价档位","长上下文"));
    if(r.estimated_usd!=null && /^gpt-(realtime|audio|4o(-mini)?-realtime)/i.test(r.model||""))meta.push(pair("计价口径","文本等效"));
    for(const [key,value] of imageFacts(r))meta.push(pair(key,value));
    if(s.read_timeout_retry)meta.push(pair("首次读取","等待响应头超时"),pair("原账号重试",r.result==="success"||r.result==="updated"?"已恢复":"未恢复"));
    else if(s.first_attempt_status)meta.push(pair("首次读取","HTTP "+s.first_attempt_status),pair("原账号重试",r.result==="success"||r.result==="updated"?"已恢复":"未恢复"));
    if(r.operation==="codex_search" && s.search_retry_skip){
      const reason={request:"请求格式不符合条件",response:"响应或请求头不允许重试",backoff:"上游已指定等待时间",session:"响应涉及会话变更、重定向或认证",cookie:"响应设置了可能影响会话的 Cookie",redirect:"上游返回跳转地址",authentication:"上游要求身份验证",stream:"请求使用流式传输",media:"响应格式未确认为 JSON",body:"无法确认是完整的只读查询",grant:"授权或剩余等待时间不满足条件",interrupted:"连接或授权状态发生变化"};
      if(Object.hasOwn(reason,s.search_retry_skip))meta.push(pair("未自动重试",reason[s.search_retry_skip]));
    }
    if(s.http_status && s.http_status!==r.status_code)meta.push(pair("审计状态码",r.status_code));
    if(operations[r.operation] && operations[r.operation]!==endpoint(r)) meta.unshift(pair("操作类型",operations[r.operation]));
    if(admin) meta.unshift(pair("网络端口",port(r)));
    meta.unshift(pair("客户端",clientLabel(r)),pair("应用",product(r)),pair("接口",endpoint(r)));
    meta.unshift(...requestFacts(r).map(([k,v])=>pair(k,v)));
    if (autoSelected(r)) {
      meta.unshift(pair("模型状态","自动选模"));
    } else if (hasModelMismatch(r)) {
      meta.unshift(`<div class="rec-kv rec-kv-model"><dt>模型状态</dt><dd><span class="badge warn rec-model-pill">模型已切换</span></dd></div>`);
    }
    if(r.error) meta.push(pair("错误分类",r.error));
    meta.push(pair("计量来源",sourceLabel(r)));
    if((r.product==="api" || r.product==="claude" || s.cache_write_tokens > 0) && metered(r)){
      meta.push(pair("缓存写入",s.cache_write_tokens==null?"未上报":fmtNumber(s.cache_write_tokens)+" Token"));
      if(cacheWrites(r) && r.model?.startsWith("claude-"))meta.push(pair("其中 1 小时写入",s.cache_write_1h_tokens==null?"时长未上报，按 5 分钟估算":fmtNumber(s.cache_write_1h_tokens)+" Token"));
      else if(cacheWrites(r) && r.product!=="claude")meta.push(pair("其中 12 小时写入",s.cache_write_12h_tokens==null?"未单独上报":fmtNumber(s.cache_write_12h_tokens)+" Token"));
    }
    if(r.kind==="model" || metered(r)) {
      const fr = firstResponse(r), fb = firstBodyText(r);
      meta.push(pair("首响应耗时",firstTime(r)));
      if(fr!=null)meta.push(pair("计时依据","上游首响应"));
      meta.push(pair("首正文耗时",durationText(fb,useElapsedRate(r))));
      if(textRate(r)!=null) {
        meta.push(pair("首末正文间隔",durationText(s.last_text_ms-fb,true)));
      }
      if(useElapsedRate(r)) {
        meta.push(pair("全程均速",`${mark(r)}${tps(r)} Token/s`),pair("计速说明",elapsedRateNote(r)));
      } else {
        meta.push(pair(visibleRate(r)?"正文 TPS":"输出 TPS",speed(r)));
        const bodySpan=visibleRate(r) && rateBasis(r);
        if(bodySpan){
          if(fr!=null)meta.push(pair("首响应至正文",fmtNumber(fb-fr)+" ms"));
          meta.push(pair("正文计速区间",fmtNumber(bodySpan.ms)+" ms"));
        }else if(elapsedRateNote(r))meta.push(pair("计速说明",elapsedRateNote(r)));
      }
    }
    parts.push(`<dl>${meta.join("")}</dl>`);
    if(isReport(r) && multiplier(r.included_multiplier)) parts.push(`<p class="muted">${speedNote(r)}</p>`);
    if(r.kind === "quota" && !voice(r)){
      parts.push('<h3>查询时快照</h3>');
      if(s.windows?.length) parts.push(s.windows.map(w=>`<div class="rec-window"><strong>${esc(windowName(w))}剩余</strong>${bar(w)}<small>${w.reset_at ? esc(stamp(w.reset_at))+" 重置":"未记录重置时间"}</small></div>`).join(""));
      else parts.push('<p class="muted">本次未记录额度窗口。</p>');
    }
    if(r.kind === "catalog") parts.push(`<h3>返回模型数量</h3><strong class="rec-figure">${s.model_count == null?"未记录":fmtNumber(s.model_count)}</strong>`);
    if(r.kind === "connection") parts.push(`<p class="muted">仅记录握手结果和建立耗时，无法推断会话时长。</p>`);
    if(r.kind === "connector" && r.result === "success") parts.push('<p class="muted">请求已完成，授权状态以应用确认结果为准。</p>');
    if(localEstimate(r)){
      parts.push(`<div class="rec-meter"><small>本地估算 · 可见文本合计</small><strong class="rec-figure">≈${fmtNumber(shownTotal(r))} Token</strong>
        <dl>${pair("可见输入","≈"+fmtNumber(s.local_input_tokens))}${pair("可见输出","≈"+fmtNumber(s.local_output_tokens))}${pair("上游总用量","未上报")}${pair("缓存率","未上报")}${pair("等效费用","未计入")}</dl>
        <p class="muted">仅估算本轮输入文字和回复正文，不含历史、图片、隐藏推理或工具，不参与计费。${visibleRate(r)&&rateBasis(r)?"正文 TPS 按可见输出量除以首正文至结束的时间计算。":""}</p></div>`);
    } else if(metered(r)){
      const base = reportedInput(r);
      const comparison = cacheComparison(r);
      const formula = base
        ? `<p class="muted">本轮缓存读取 ${fmtNumber(r.cached_tokens)} ÷ 本轮输入 ${fmtNumber(base)}。输入已含缓存，计费采用实际读取量。${esc(comparison)}</p>`
        : (comparison ? `<p class="muted">${esc(comparison)}</p>` : "");
      parts.push(`<div class="rec-meter"><small>已上报用量</small><strong class="rec-figure">${fmtNumber(total(r))} Token</strong>${composition(r)}${feeItems(r)}${outputDetail(r)}
        <dl>${previousFields(r).map(([k,v])=>pair(k,v)).join("")}<div class="rec-kv"><dt>缓存命中率</dt><dd>${cacheBreakdown(r)}</dd></div></dl>${formula}
        <div class="rec-cost"><small>API 等效金额</small><strong>${cost(r.estimated_usd)}</strong>${priceNotes(r)}</div></div>`);
    } else if (rejected(r)) parts.push('<p class="muted">未调用模型，不计入用量记录。</p>');
    else if (r.kind === "model" && !voice(r)) {
      parts.push((r.product === "chatgpt" || r.product === "web-chat")
        ? '<p class="muted">本条 ChatGPT 请求未记录可核实的 Token 数，未计入用量记录。</p>'
        : '<p class="muted">未上报 Token，未计入用量记录。</p>');
    }
    return parts.join("");
  }
  const auditFields = ["id","timestamp","tracking_id","employee_id","device_id","upstream_account_id","auth_mode","surface","original_host","method","path","model","requested_model","response_model","status_code","latency_ms","input_tokens","output_tokens","cached_tokens","estimated_usd","error","kind","product","endpoint","operation","original_port","result","input_usd","cache_usd","output_usd","saved_usd","previous_input_tokens","previous_output_tokens","previous_cached_tokens","cache_rate_base_tokens","cache_rate_percent","first_text_ms","output_tps","local_input_tokens","local_output_tokens","usage_source","first_attempt_status","cache_write_tokens","cache_write_12h_tokens","cache_write_usd","long_context","cache_write_1h_tokens","reasoning_output_tokens","text_output_tokens","first_response_ms","first_output_ms","output_tps_basis","model_selection","requested_service_tier","service_tier","service_tier_source","billing_service_tier","billing_multiplier","included_multiplier","standard_usd","tier_extra_usd","included_tier","included_tier_source","credit_multiplier","standard_credits","included_credits","purchased_credits","last_text_ms","text_interval_tps","request_issue","transport_failure","cache_baseline","cache_hint_kind","previous_turn_gap_seconds","read_timeout_retry","upload_retry","image_input_tokens","image_text_input_tokens","image_estimate_upper_usd","plan_equivalent_usd","subscription_id","subscription_label","reasoning_effort","stream","request_body_ms","prepared_ms","upstream_send_ms","upstream_headers_ms","upstream_body_bytes"];
  const usageExportFields = [...auditFields.slice(0,22),"client",...auditFields.slice(22)];
  function exportRows(rows,format,view){
    const fields = view === "usage" ? usageExportFields : auditFields;
    const data = rows.map(r=>{
      const base = reportedInput(r);
      const row = Object.fromEntries(fields.map(k=>[k,r[k] ?? ""]));
      row.path = (r.path||"").split(/[?#]/)[0];
      row.requested_model = requestedModel(r);
      row.response_model = responseModel(r);
      row.model_selection = modelSelection(r);
      const tiers=tierData(r);
      row.requested_service_tier=tiers.requested;
      row.service_tier=tiers.tier;
      row.service_tier_source=tiers.source;
      row.billing_service_tier=isReport(r)?tierName(r.billing_service_tier):"";
      for(const field of ["billing_multiplier","included_multiplier","standard_usd","tier_extra_usd","credit_multiplier","standard_credits","included_credits","purchased_credits"]){
        if(!isReport(r) || !Number.isFinite(row[field])) row[field]="";
      }
      if (view === "usage") row.client = r.snapshot?.client || "";
      for(const key of ["request_issue","transport_failure","cache_baseline","cache_hint_kind","previous_turn_gap_seconds","read_timeout_retry","upload_retry","reasoning_effort","stream","request_body_ms","prepared_ms","upstream_send_ms","upstream_headers_ms","upstream_body_bytes"]) {
        row[key]=r.snapshot?.[key] ?? "";
      }
      if (r.snapshot?.image_input_tokens!=null && /^gpt-image-/i.test(r.model||"") && r.snapshot.image_input_tokens<=r.input_tokens) {
        row.image_input_tokens=r.snapshot.image_input_tokens;
        row.image_text_input_tokens=r.input_tokens-row.image_input_tokens;
      }
      row.previous_input_tokens = r.snapshot?.previous_input_tokens ?? "";
      row.previous_output_tokens = r.snapshot?.previous_output_tokens ?? "";
      row.previous_cached_tokens = r.snapshot?.previous_cached_tokens ?? "";
      row.cache_write_tokens = r.snapshot?.cache_write_tokens ?? "";
      row.cache_write_12h_tokens = r.snapshot?.cache_write_12h_tokens ?? "";
      row.cache_write_1h_tokens = r.snapshot?.cache_write_1h_tokens ?? "";
      [row.reasoning_output_tokens,row.text_output_tokens]=outputParts(r) || ["",""];
      row.cache_rate_base_tokens = base ?? "";
      row.first_response_ms = validTiming(r, r.snapshot?.first_response_ms) ?? "";
      row.first_output_ms = validTiming(r, r.snapshot?.first_output_ms) ?? "";
      row.first_text_ms = firstBodyText(r) ?? "";
      row.first_attempt_status=r.snapshot?.first_attempt_status??"";
      row.output_tps = tps(r) ?? "";
      row.last_text_ms = validTiming(r,r.snapshot?.last_text_ms) ?? "";
      row.text_interval_tps = textRate(r) ?? "";
      row.output_tps_basis = row.output_tps===""?"":rateBasis(r).basis;
      row.usage_source = localEstimate(r)?"local_visible_text":isReport(r)?"provider":sourceLabel(r)==="未上报"?"unreported":"";
      if(localEstimate(r)){
        row.local_input_tokens=r.snapshot.local_input_tokens;
        row.local_output_tokens=r.snapshot.local_output_tokens;
        for(const key of ["input_tokens","output_tokens","cached_tokens","cache_rate_base_tokens","cache_rate_percent","cache_write_tokens","cache_write_1h_tokens","cache_write_12h_tokens","estimated_usd","input_usd","output_usd","cache_usd","saved_usd","cache_write_usd"])row[key]="";
        return row;
      }
      const read=cacheRateRead(r.cached_tokens,base);
      row.cache_rate_percent = read==null ? "" : read===base ? 100 : 100*read/base;
      return row;
    });
    const csv = value => {
      let text = String(value);
      if(typeof value === "string" && /^(?:\s*[=+\-@]|[\t\r\n])/.test(text)) text = "'"+text;
      return '"'+text.replaceAll('"','""')+'"';
    };
    const body = format === "json" ? JSON.stringify(data,null,2) : "\ufeff"+[fields.join(","),...data.map(r=>fields.map(k=>csv(r[k])).join(","))].join("\r\n");
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([body],{type:format === "json"?"application/json":"text/csv;charset=utf-8"}));
    a.download = `relay-${view}-${Date.now()}.${format}`;
    a.click();
    setTimeout(()=>URL.revokeObjectURL(a.href),1000);
  }
  const titles = {usage:"用量记录",logs:"请求日志"};
  // Per-view state keeps the source page intact across a linked lookup.
  function mount(host,opt){
    const admin = opt.scope==="admin", local = opt.scope==="local";
    const motion=window.RelayMotion;
    const base = admin?"/api/admin/":local?"/__relay/ui/api/":"/api/portal/";
    const q = sel=>host.querySelector(sel);
    const contextCols = {time:"时间",...(admin?{employee_id:"用户"}:{}),subscription_label:"订阅",...(!local?{subscription_id:"订阅编号"}:{}),...(admin?{upstream_account_id:"上游账号"}:{}),...(!local?{device_id:"设备"}:{}),client:"客户端",product:"应用",endpoint:"接口",...(admin?{original_port:"端口"}:{}),model:"模型",requested_model:"请求模型",response_model:"回执模型",reasoning_effort:"思考强度",stream:"输出方式",service_tier:"速度 / 倍率",requested_service_tier:"请求速度",response_service_tier:"回执速度"};
    const amounts = {input_tokens:"输入",cached_tokens:"缓存读取",cache_write_tokens:"缓存写入",previous_input_tokens:"上轮输入",previous_cached_tokens:"上轮缓存读取",previous_output_tokens:"上轮输出",output_tokens:"输出",reasoning_output_tokens:"思考 Token",text_output_tokens:"正文 Token",rate:"缓存率",total:"总 Token"};
    const money = {billing_multiplier:"API 倍率",included_multiplier:"套餐倍率",credit_multiplier:"点数倍率",estimated_usd:"等效 USD",saved_usd:"缓存节省",input_usd:"输入费用",cache_usd:"缓存费用",output_usd:"输出费用",standard_usd:"标准费用",tier_extra_usd:"加速费用",included_credits:"套餐点数",purchased_credits:"购买点数"};
    const timings = {first_response_ms:"首响应",first_output_ms:"首次输出",first_text_ms:"首正文",latency_ms:"总耗时",tps:"TPS",request_body_ms:"请求上传",prepared_ms:"请求准备",upstream_send_ms:"上游发送",upstream_headers_ms:"回包等待",upstream_body_bytes:"上行体积",upload_retry:"上传重试"};
    const other = {result:"结果",http_status:"HTTP",usage_source:"计量来源",id:"请求编号",error:"错误码",operation:"操作类型",plan_type:"订阅类型",model_count:"返回模型数",...(admin?{tracking_id:"追踪 ID",method:"请求方法",path:"请求路径"}:{})};
    const controls = {...amounts,...money,...timings,service_tier:contextCols.service_tier,result:other.result};
    const columns = {...contextCols,...amounts,...money,...timings,...other,action:"操作"};
    const logInfo={kind:"请求类型",summary:"返回摘要",diagnostic:"异常摘要",quota_short:"短周期剩余",quota_week:"7 天剩余",next_reset:"下次重置"};
    const logs = {...contextCols,...logInfo,...other,...amounts,...money,...timings};
    const defaultKeys=["time","employee_id","subscription_label",...(!admin?["device_id"]:[]),"client","product","endpoint","model","service_tier","input_tokens","cached_tokens","output_tokens","rate","estimated_usd","first_response_ms","first_text_ms","latency_ms","tps","action"];
    const defaults = defaultKeys.filter(k=>Object.hasOwn(columns,k));
    const logDefaults=["time","employee_id","subscription_label",...(!admin?["device_id"]:[]),"kind","summary","result","service_tier","input_tokens","output_tokens","rate","estimated_usd","first_response_ms","first_text_ms","latency_ms","tps"].filter(k=>Object.hasOwn(logs,k));
    const key = "relay.records.columns."+opt.scope;
    let legacy = [...defaults];
    try {
      const saved = JSON.parse(localStorage.getItem(key));
      if (Array.isArray(saved) && saved.includes("time")) legacy = saved.includes("tps") || saved.includes("first_text_ms") || localStorage.getItem(key+".metrics") ? saved : [...new Set([...saved,"input_tokens","output_tokens","rate","estimated_usd","latency_ms","first_text_ms","tps"])];
      if (legacy.includes("first_text_ms") && !legacy.includes("first_response_ms") && !localStorage.getItem(key+".response")) legacy=[...legacy,"first_response_ms"];
      if (legacy.includes("product") && !legacy.includes("endpoint") && !localStorage.getItem(key+".endpoint")) legacy=[...legacy,"endpoint"];
      if (!legacy.includes("client") && !localStorage.getItem(key+".client")) legacy=[...legacy,"client"];
      if (!legacy.includes("service_tier") && !localStorage.getItem(key+".tier")) legacy=[...legacy,"service_tier"];
    } catch { /* Storage is optional. */ }
    const preferences = new Map();
    let enabled=[],custom=false;
    const choices=()=>view==="logs"?logs:columns;
    const storageKey=()=>key+".v2."+view+(opt.owner?.()?"."+opt.owner():"");
    function loadColumns(){
      const storage=storageKey();
      let picked=preferences.get(storage);
      if(!picked)try{picked=JSON.parse(localStorage.getItem(storage))}catch{/* Only keep this page's choices. */}
      const valid=Array.isArray(picked)?Object.keys(choices()).filter(k=>picked.includes(k)):[];
      custom=Array.isArray(picked)&&(picked.length===0||valid.length>0);
      enabled=custom?valid:view==="logs"?logDefaults:[...new Set([...legacy.filter(k=>Object.hasOwn(columns,k)),"subscription_label"])];
    }
    function columnPicker(){
      const groups=[["请求与订阅",contextCols],["记录与状态",{...logInfo,...other,action:1}],["Token 与缓存",amounts],["费用",money],["响应与耗时",timings]];
      return `<details class="rec-dropdown rec-columns"><summary class="btn">${icon("settings",16)}列设置</summary>
       <div><div class="rec-col-head"><b>${titles[view]}</b><span data-col-count aria-live="polite">已选 ${enabled.length} 项</span><input type="search" data-find-column placeholder="搜索字段名" aria-label="搜索字段名" autocomplete="off"></div>
       ${groups.map(([name,entries])=>`<fieldset><legend>${name}</legend>${Object.keys(entries).filter(k=>Object.hasOwn(choices(),k)).map(k=>`<label class="rec-check"><input type="checkbox" value="${k}" data-col ${enabled.includes(k)?"checked":""}>${choices()[k]}</label>`).join("")}</fieldset>`).join("")}
       <div class="rec-col-actions">${button("columns-all","全选","btn ghost")}${button("columns-none","清空","btn ghost")}${button("columns-compact","精简","btn ghost")}${button("defaults","恢复默认列","btn ghost")}</div></div></details>`;
    }
    const init = () => ({filters:{},page:1,limit:20,range:"24",selected:null,scroll:0,data:null,models:[],more:false,distribution:false,auto:false,exact:false});
    let states = {logs:init(),usage:init()}, view="", state, sequence=0, timer, entities, serverEntities=null, controller;
    let subscriptions={}, subscriptionController;
    let removeSwipe, removeDismiss, retryPage;
    const usage = ()=>view==="usage";
    const button = (action,title,className="btn",attrs="")=>`<button type="button" class="${className}" data-rec="${action}" ${attrs}>${title}</button>`;
    function options(values,selected){
      return Object.entries(values).map(([v,label])=>`<option value="${esc(v)}"${String(selected)===v?" selected":""}>${esc(label)}</option>`).join("");
    }
    function entityOptions(fn){
      return Object.fromEntries((fn?.() || []).map(ent=>[ent.id,String(ent.name || "").trim() || ent.id]));
    }
    function mergeServerMap(baseMap, extraMap){
      const out = {...baseMap};
      if (extraMap && typeof extraMap === "object") {
        for (const [id, name] of Object.entries(extraMap)) {
          const clean = String(name || "").trim();
          if (id && clean) out[id] = clean;
        }
      }
      return out;
    }
    function buildEntities(){
      return {
        employee_id: mergeServerMap(entityOptions(opt.employees), serverEntities?.employees),
        device_id: mergeServerMap(entityOptions(opt.devices), serverEntities?.devices),
        upstream_account_id: mergeServerMap(entityOptions(opt.accounts), serverEntities?.accounts)
      };
    }
    function shortUnknownID(id){
      return id.length > 14 ? id.slice(0, 8) + "…" + id.slice(-4) : id;
    }
    const deletedEntityMeta = {
      employee_id: { prefix: "emp_", mapKey: "employees", tag: "已删除用户" },
      upstream_account_id: { prefix: "acct_", mapKey: "accounts", tag: "已删除账号" },
      device_id: { prefix: "dev_", mapKey: "devices", tag: "已删除设备" }
    };
    function deletedEntityTag(key, id){
      if (!admin || !id || serverEntities == null) return "";
      const meta = deletedEntityMeta[key];
      if (!meta || !id.startsWith(meta.prefix)) return "";
      const authoritative = serverEntities[meta.mapKey];
      if (!authoritative || typeof authoritative !== "object") return "";
      return Object.prototype.hasOwnProperty.call(authoritative, id) ? "" : meta.tag;
    }
    function label(key,id){
      if (!id) return "—";
      const deleted = deletedEntityTag(key, id);
      if (deleted) return deleted + " (" + shortUnknownID(id) + ")";
      const mapped = entities?.[key]?.[id];
      if (mapped) return mapped;
      return id;
    }
    function labelTitle(key,id){
      if (!id) return "";
      const deleted = deletedEntityTag(key, id);
      if (deleted) return deleted + " · " + id;
      return label(key,id);
    }
    function syncEntitySelects(){
      if (!admin) return;
      const list = [
        ["#audEmp", "employee_id", "全部用户"],
        ["#audAcc", "upstream_account_id", "全部账号"],
        ["#audDevice", "device_id", "全部设备"]
      ];
      for (const [sel, key, title] of list) {
        const el = q(sel);
        if (!el) continue;
        const keep = el.value;
        const entries = {"":title, ...(entities[key] || {})};
        if (keep && !Object.prototype.hasOwnProperty.call(entries, keep)) entries[keep] = label(key, keep);
        updateHTML(el, options(entries, keep));
        if (el.value !== keep) el.value = keep;
      }
    }
    function entitySignature(rows){
      if (!admin || !rows?.length) return "";
      const seen = new Set(), parts = [];
      for (const r of rows) {
        for (const key of ["employee_id", "upstream_account_id", "device_id"]) {
          const id = r[key];
          if (!id) continue;
          const k = key + ":" + id;
          if (seen.has(k)) continue;
          seen.add(k);
          parts.push(k + "=" + label(key, id));
        }
      }
      return parts.join("\x1f");
    }
    const ck = (id,text,checked)=>`<label class="rec-check"><input id="${id}" type="checkbox" ${checked?"checked":""}>${text}</label>`;
    function selectOptions(key,title,values){
      const selected = state.filters[key];
      const entries = {"":title,...values};
      if(selected && !Object.prototype.hasOwnProperty.call(entries,selected)) entries[selected]=label(key,selected);
      return options(entries,selected);
    }
    function select(id,key,title,values){
      return `<select id="${id}" name="${key}" aria-label="${title}">${selectOptions(key,title,values)}</select>`;
    }
    // Only the portal supplies a personal catalog. Fetch it separately so a
    // slow catalog does not hold up the first page or reset other filters.
    async function readSubscriptions(){
      subscriptionController=new AbortController();
      const {signal}=subscriptionController;
      try {
        const rows=await opt.subscriptions(signal);
        if(signal.aborted)return;
        subscriptions=Object.fromEntries(rows.map(s=>[s.id,s.name]));
        const el=q("#audSubscription");
        if(el){
          el.innerHTML=selectOptions("subscription_id","全部订阅",subscriptions);
          syncAppliedFilters();
        }
      } catch(error) {
        if(!signal.aborted && error.status!==401)toast("订阅列表暂不可用，重新进入本页可重试。","error");
      }
    }
    const localDate = v => {
      const d = new Date(v);
      return new Date(d.getTime()-d.getTimezoneOffset()*60000).toISOString().slice(0,19);
    };
    function extraFilterCount(f){
      let n=0;
      if(!local && f.device_id) n++;
      if(admin && f.surface) n++;
      if(f.result) n++;
      if(f.status_min || f.status_max) n++;
      if(usage()){
        if(f.sort) n++;
        if(f.errors_only) n++;
      }
      if(admin && f.employee_id) n++;
      if(admin && f.upstream_account_id) n++;
      if(f.model) n++;
      if(f.service_tier) n++;
      return n;
    }
    function syncFilters(width){
      const f=state.filters;
      const hidden=width<=680 ? [f.product,f.endpoint].filter(Boolean).length : 0;
      const n=extraFilterCount(f)+hidden;
      const badge=q(".rec-filter-count");
      badge.hidden=!n;
      badge.textContent=String(n);
      badge.setAttribute("aria-label",`已启用 ${n} 项筛选`);
    }
    // Show the submitted filters even when the form is collapsed or being edited.
    function syncAppliedFilters(){
      const f=state.filters, form=q("#auditForm");
      const names={search:"搜索",subscription_id:"订阅",product:"应用",endpoint:"接口",employee_id:"用户",upstream_account_id:"上游账号",model:"模型",service_tier:"速度档位",device_id:"设备",surface:"来源标识",result:"结果",status_min:"HTTP",sort:"排序",errors_only:"仅异常"};
      const chips=[];
      for(const [key,name] of Object.entries(names)){
        if(!f[key]) continue;
        let value=f[key];
        if(key==="status_min") value=Math.floor(value/100)+"xx";
        else if(key!=="errors_only"){
          const el=form.elements.namedItem(key);
          if(!el) continue;
          if(el.options) value=Array.from(el.options).find(o=>o.value===value)?.textContent || value;
        }
        const text=key==="errors_only"?name:name+" "+value;
        chips.push(button("drop-filter",`<span>${esc(text)}</span>`+icon("close",13),"rec-picked",`data-filter="${key}" aria-label="移除筛选 ${esc(text)}"`));
      }
      updateHTML(q(".rec-applied"),chips.join(""));
    }
    function releaseSwipes(){
      removeSwipe?.();
      removeDismiss?.();
      removeSwipe=removeDismiss=null;
    }
    function renderShell(){
      releaseBackground();
      releaseSwipes();
      retryPage=null;
      const strip=q(".rec-kinds"), oldTab=strip?.querySelector("[aria-pressed=true]");
      const offset=strip?.scrollLeft||0;
      const mark=oldTab?.offsetLeft;
      const tabFocus=strip?.contains(document.activeElement);
      const f = state.filters;
      entities = buildEntities();
      const status = f.status_min ? Math.floor(f.status_min/100) : "";
      const extra = [
        admin&&select("audEmp","employee_id","全部用户",entities.employee_id),
        admin&&select("audAcc","upstream_account_id","全部账号",entities.upstream_account_id),
        modelFilter(f),
        select("audTier","service_tier","全部档位",{changed:"档位不一致",default:"请求 标准",fast:"请求 Fast",ultrafast:"请求 Ultrafast",flex:"请求 Flex",unknown:"未记录档位"}),
        !local&&select("audDevice","device_id","全部设备",entities.device_id),
        admin&&`<input id="audSurface" name="surface" placeholder="来源标识" aria-label="来源标识" value="${esc(f.surface)}">`,
        select("audResult","result","全部结果",outcomes),
        `<select id="audStatus" name="status" aria-label="状态码"><option value="">状态码</option>${options({1:"1xx",2:"2xx",3:"3xx",4:"4xx",5:"5xx"},status)}</select>`,
        usage()&&select("recSort","sort","按时间排序",{cost:"按金额降序"}),
        usage()&&ck("audErrorsOnly","仅异常",f.errors_only)
      ].filter(Boolean).join("");
      const tabs = Object.entries({"":"全部",...kinds}).map(([k,name])=>`<button type="button" data-kind="${k}" aria-pressed="${(f.kind||"")===k}">${name}<span aria-hidden="true"></span></button>`).join("");
      host.innerHTML = `<div class="rec-workspace rec-${opt.scope}">
        <div class="rec-head"><h1 class="rec-title">${titles[view]}</h1>
          <div class="rec-actionbar">${ck("auditAuto","每 15 秒刷新",state.auto)}
          <select id="recRange" aria-label="记录时间范围">${options({1:"近 1 小时",24:"近 24 小时",168:"近 7 天",720:"近 30 天",custom:"自定义时间"},state.range)}</select>
          ${button("refresh",icon("refresh",16)+"<span>刷新</span>","btn",'aria-label="刷新记录"')}
          ${columnPicker()}
          ${admin?`<details class="rec-dropdown rec-exports"><summary class="btn">${icon("download",16)}导出</summary><div><small>导出当前页全部字段</small>${["CSV","JSON"].map(t=>button(t,"导出 "+t,"btn ghost",`id="export${t}" disabled`)).join("")}</div></details>`:""}
          </div>
        </div>
        <div class="rec-relation">
          <span>${usage()?"仅含有 Token 记录的请求，可按编号查日志":"全部请求 · 有 Token 的调用另列用量明细"}</span>
          <span class="rec-counts"></span>
          ${f.id?button("exit-locate",usage()?"返回全部用量":"返回全部请求","btn small"):button("switch-view",(usage()?"查看请求日志":"查看用量记录")+" "+icon("arrowRight",14),"rec-link")}
        </div>
        <div class="rec-custom" ${state.range==="custom"?"":"hidden"}>
          <label>开始<input type="datetime-local" step="1" value="${localDate(f.since||Date.now()-86400000)}"></label>
          <label>结束<input type="datetime-local" step="1" value="${localDate(f.until||Date.now())}"></label>
          ${button("dates","应用时段","btn primary")}
        </div>
        ${usage()?'<div class="rec-stats"></div>':""}
        <form id="auditForm" class="rec-filters">
          <div class="rec-basic">
          <label class="rec-find">${icon("search",17)}<input name="search" type="search" id="audSearch" maxlength="256" placeholder="搜索请求编号或模型" aria-label="搜索请求编号或模型" value="${esc(f.search||f.id)}"></label>
          ${opt.subscriptions?select("audSubscription","subscription_id","全部订阅",subscriptions):""}
          ${select("audProduct","product","全部应用",products)}
          ${select("audEndpoint","endpoint","全部接口",endpoints)}
          ${button("more",icon("filter",15)+"更多筛选"+'<span class="rec-filter-count" hidden></span>',"btn",`aria-expanded="${state.more}"`)}
          <button class="btn primary" type="submit" data-rec="apply">查询</button>
          ${button("reset","重置","btn ghost")}
          ${usage()?ck("recExact","精确数值",state.exact):button("distribution",icon("chart",16)+(state.distribution?"收起分布":"时间分布"),"btn ghost")}
          </div>
          <div class="rec-extra" ${state.more?"":"hidden"}>${extra}</div>
          <div class="rec-applied" role="group" aria-label="已应用的筛选"></div>
          ${!usage()?`<div class="rec-chart" ${state.distribution?"":"hidden"}></div><div class="rec-tabbar"><div class="rec-kinds">${tabs}</div>${ck("audErrorsOnly","仅异常",f.errors_only)}</div>`:""}
        </form>
        <div class="rec-status" role="status"></div>
        <div class="rec-body"><div class="rec-main"><div class="rec-scroll"></div><div class="rec-footer" role="group" aria-label="记录分页"></div></div><aside class="rec-panel" id="auditDetailDialog" aria-label="请求详情" hidden></aside></div>
        <div class="rec-footnote"></div></div>`;
      syncFilters(host.clientWidth);
      syncAppliedFilters();
      q("#auditForm").addEventListener("submit",event=>{event.preventDefault(); applyFilters();});
      const selected=q(".rec-kinds [aria-pressed=true]");
      if(selected){
        const bar=selected.parentElement;
        bar.scrollLeft=offset;
        if(tabFocus)selected.focus({preventScroll:true});
        if(oldTab && oldTab.dataset.kind!==selected.dataset.kind){
          const dx=mark-selected.offsetLeft;
          if(Math.abs(dx)<bar.clientWidth)motion.play(selected.firstElementChild,
            [{transform:`translateX(${dx}px)`},{transform:"translateX(0)"}]);
        }
        revealTab(selected,!!oldTab);
      }
      const scroll=q(".rec-scroll");
      const swipePage=step=>{if(state.data)pageTo(state.page+step);};
      removeSwipe=motion.swipe(scroll,{
        track:()=>state.data?.total>state.limit?scroll:null,
        prev:()=>swipePage(-1),next:()=>swipePage(1),ignore:".rec-expanded,button,a"
      });
      const panel=q(".rec-panel");
      removeDismiss=motion.swipe(panel,{
        track:()=>panel.matches("[aria-modal=true]")?panel:null,
        ignore:"button,a,summary",prev:()=>{if(panel.matches("[aria-modal=true]"))selectRow(null);}
      });
    }
    function revealTab(tab,animate){
      const bar=tab.parentElement;
      const start=tab.offsetLeft-10, end=tab.offsetLeft+tab.offsetWidth+10-bar.clientWidth;
      const left=Math.max(end,Math.min(start,bar.scrollLeft));
      bar.scrollTo({left,behavior:animate && !motion.reduced?"smooth":"instant"});
    }
    function modelOptions(){
      const list = Array.isArray(state?.models) ? state.models : [];
      return Object.fromEntries(list.map(m => [m, m === "unpriced" ? "未定价模型" : m]));
    }
    function modelFilter(f){
      return `<select id="audModel" name="model" aria-label="模型名称">${selectOptions("model","全部模型",modelOptions())}</select>`;
    }
    function copyID(r){
      return button("copy",esc(r.id)+icon("copy",14),"rec-id",`title="复制请求编号" data-id="${esc(r.id)}"`);
    }
    function link(r){
      return button("link",usage()?"查日志 "+icon("external",13):"查看用量记录 "+icon("arrowRight",15),usage()?"rec-link":"btn primary",`data-id="${esc(r.id)}"`);
    }
    function receipt(r){
      const issue = r.result==="interrupted" && r.snapshot?.stream_end ? diagnosis(r) : null;
      const meta=`<div class="rec-meta">${badge(r)} ${issue ? `<span>${esc(issue[0])}</span>` : ""} ${esc(stamp(r.timestamp))} ${esc([r.employee_id&&label("employee_id",r.employee_id),r.device_id&&r.device_id!=="api"&&label("device_id",r.device_id),r.upstream_account_id&&label("upstream_account_id",r.upstream_account_id)].filter(Boolean).join(" · "))}</div>`;
      if(localEstimate(r))return `<div class="rec-receipt"><div>请求编号 ${copyID(r)}</div><div class="rec-visible-detail">${detail(r,admin)}</div>${meta}</div>`;
      const comparison = cacheComparison(r);
      const tierInfo = [...tierFacts(r),...imageFacts(r)];
      const base = reportedInput(r);
      const facts=requestFacts(r);
      const modelState=autoSelected(r)?'<span>自动选模</span>':hasModelMismatch(r)?'<span class="badge warn rec-model-pill">模型已切换</span>':"";
      const cacheWriteSpan = (r.product === "claude" || r.snapshot?.cache_write_tokens > 0) && r.snapshot?.cache_write_tokens != null
        ? `<span>缓存写入 ${fmtNumber(r.snapshot.cache_write_tokens)} Token</span>`
        : "";
      return `<div class="rec-receipt">
        ${facts.length?`<div class="rec-receipt-model${hasModelMismatch(r)?"":" rec-auto-receipt"}">${modelState}${facts.map(([k,v])=>`<span>${esc(k)} <b>${esc(v)}</b></span>`).join("")}</div>`:""}
        ${tierInfo.length?`<div class="rec-tier-info">${tierInfo.map(([k,v])=>`<span>${esc(k)} <b>${esc(v)}</b></span>`).join("")}${multiplier(r.included_multiplier)?`<small>${speedNote(r)}</small>`:""}</div>`:""}
        <div><span>请求编号 ${copyID(r)}</span>
        <span>HTTP 响应 ${esc(code(r)||"未记录")} · 计量来源 ${esc(sourceLabel(r))}</span>
        <span>客户端 ${esc(clientLabel(r))} · 应用 ${esc(product(r))} · 接口 ${esc(endpoint(r))}${admin?` · 网络端口 ${port(r)}`:""}</span>
        ${admin && r.path?`<span class="rec-route">${esc([r.method,r.path.split(/[?#]/)[0]].filter(Boolean).join(" "))}</span>`:""}<span>首响应 ${firstTime(r)} · 首正文 ${durationText(firstBodyText(r),useElapsedRate(r))} · 总耗时 ${elapsed(r)} · ${useElapsedRate(r)?`全程均速 ${mark(r)}${tps(r)} Token/s`:`TPS ${speed(r)}`}</span>${previousFields(r).map(([k,v])=>`<span>${k} ${v}</span>`).join("")}<span>缓存命中率 ${cacheBreakdown(r)}</span>${cacheWriteSpan}
        ${base ? `<span>缓存读取 ${fmtNumber(r.cached_tokens)} ÷ 本轮输入 ${fmtNumber(base)}</span>` : ""}
        <span>合计 <b>${fmtNumber(total(r))} Token</b></span>${composition(r)}</div>
        ${useElapsedRate(r)?`<p class="muted">${esc(elapsedRateNote(r))}</p>`:""}
        ${comparison ? `<p class="muted">${esc(comparison)}</p>` : ""}
        <div>${feeItems(r)}${priceNotes(r)}</div>
        ${outputDetail(r)}
        ${cacheWrites(r) && r.model?.startsWith("claude-")?`<small class="muted">${r.snapshot.cache_write_1h_tokens==null?"写入时长未上报，按 5 分钟估算":"5 分钟写入 "+fmtNumber(cacheWrites(r)-r.snapshot.cache_write_1h_tokens)+" · 1 小时写入 "+fmtNumber(r.snapshot.cache_write_1h_tokens)+" Token"}</small>`:""}
        ${meta}
      </div>`;
    }
    function inspector(r){
      const tech = admin?`<details class="rec-tech"><summary>技术信息</summary><dl>${[
        ["来源",r.surface],["账号",label("upstream_account_id",r.upstream_account_id)],["请求方法",r.method],
        ["服务",r.original_host],["路径",(r.path||"").split(/[?#]/)[0]],["认证方式",r.auth_mode],["追踪 ID",r.tracking_id]
      ].filter(a=>a[1]).map(a=>pair(...a)).join("")}</dl></details>`:"";
      const modelText = displayModel(r);
      return `<div class="rec-panelhead"><h2>${esc(kind(r))}</h2>${badge(r)}${button("close",icon("close"),"icon-btn",'aria-label="关闭请求详情"')}</div>
        <p class="muted">${esc([r.employee_id&&label("employee_id",r.employee_id),r.device_id&&r.device_id!=="api"&&label("device_id",r.device_id),product(r),modelText].filter(Boolean).join(" / "))}</p>
        <small>${esc(stamp(r.timestamp))}</small><div class="rec-ref">请求编号 ${copyID(r)}</div>
        <div id="auditDetailList">${detail(r,admin)}</div>
        ${metered(r)?link(r):""}
        ${r.kind==="quota"&&!voice(r)&&opt.quota?button("quota","查看当前额度 "+icon("external",14),"btn"):""}
        ${tech}<small class="rec-privacy">${icon("shield",14)}仅元数据，不含对话正文</small>`;
    }
    function timeCell(r){
      return `<time datetime="${esc(r.timestamp)}" title="${esc(stamp(r.timestamp))}">${esc(shortTime(r.timestamp))}${day(r.timestamp)!==day(Date.now())?`<small>${esc(day(r.timestamp))}</small>`:""}</time>${custom?"":sourceBadge(r)}`;
    }
    function cell(r,key){
      const count=n=>tokenCount(n,state.exact);
      switch(key){
        case "employee_id":
          if(usage() && entities.employee_id[r.employee_id]) return button("employee",`<span class="rec-clip">${esc(label(key,r.employee_id))}</span>`,"rec-employee",`data-action="employee-detail" data-id="${esc(r.employee_id)}" aria-haspopup="dialog" title="${esc(label(key,r.employee_id))}"`);
          return esc(label(key,r.employee_id));
        case "action":return (!custom&&["err","warn"].includes(tones[r.result])?`<span class="rec-warn" title="${esc(outcome(r))}">${icon("alert",15)}</span>`:"")+link(r);
        case "time":return timeCell(r);
        case "usage_source":return sourceBadge(r);
        case "requested_model":return esc(requestedModel(r)||"—");
        case "response_model":return esc(responseModel(r)||"—");
        case "requested_service_tier":return esc(tierNames[tierData(r).requested]||"—");
        case "response_service_tier":{const t=tierData(r);return t.source==="upstream"?esc(tierNames[t.tier]||"—"):"—";}
        case "billing_multiplier":case "included_multiplier":case "credit_multiplier":return isReport(r)?esc(multiplier(r[key])||"—"):"—";
        case "subscription_label":{
          if(!r.subscription_label)return "—";
          const cut=r.subscription_label.lastIndexOf(" · ");
          return `<span class="rec-sub-name" title="${esc(r.subscription_label)}"><span>${esc(cut<0?r.subscription_label:r.subscription_label.slice(0,cut))}</span>${cut<0?"":`<b>${esc(r.subscription_label.slice(cut+3))}</b>`}</span>`;
        }
        case "kind": return esc(kind(r));
        case "summary": return summaryHTML(r);
        case "diagnostic":return esc(diagnosis(r)?.[0]||"—");
        case "next_reset":{
          const [next]=(r.snapshot?.windows||[]).map(w=>w.reset_at).filter(Boolean).sort((a,b)=>Date.parse(a)-Date.parse(b));
          return next?esc(day(next)+" "+shortTime(next).slice(0,5)):"—";
        }
        case "quota_short":case "quota_week":{
          const w=r.snapshot?.windows?.find(x=>x.kind==="main"&&x.limit_window_seconds>0&&(key==="quota_week"?x.limit_window_seconds===604800:x.limit_window_seconds<604800));
          return w?bar(w):"—";
        }
        case "http_status": return esc(code(r)||"—");
        case "id":return copyID(r);
        case "stream":return r.snapshot?.stream==null?"—":r.snapshot.stream?"流式":"非流式";
        case "reasoning_effort":return r.snapshot?.reasoning_effort?esc(effortName(r,r.snapshot.reasoning_effort)):"—";
        case "reasoning_output_tokens":case "text_output_tokens":{
          const split=outputParts(r);
          return split?count(split[key==="reasoning_output_tokens"?0:1]):"—";
        }
        case "cache_write_tokens":return r.snapshot?.cache_write_tokens==null?"—":count(r.snapshot.cache_write_tokens);
        case "input_usd":case "cache_usd":case "output_usd":return r[key]==null?"—":cost(r[key]);
        case "first_output_ms":return durationText(firstOutput(r));
        case "request_body_ms":case "prepared_ms":case "upstream_send_ms":case "upstream_headers_ms":return durationText(r.snapshot?.[key]);
        case "upstream_body_bytes":return r.snapshot?.upstream_body_bytes==null?"—":fmtNumber(r.snapshot.upstream_body_bytes)+" B";
        case "upload_retry":return r.snapshot?.upload_retry?"重试 1 次":"—";
        case "operation":return esc(operations[r.operation]||kind(r));
        case "previous_input_tokens":case "previous_cached_tokens":case "previous_output_tokens":case "model_count":return r.snapshot?.[key]==null?"—":count(r.snapshot[key]);
        case "plan_type":return esc(r.snapshot?.plan_type?(typeof planLabel==="function"?planLabel(r.snapshot.plan_type):r.snapshot.plan_type):"—");
        case "standard_usd":case "tier_extra_usd":return r[key]==null?"—":cost(r[key]);
        case "purchased_credits":case "included_credits":return r[key]==null?"—":fmtNumber(r[key]);
        case "path":return esc((r.path||"").split(/[?#]/)[0]||"—");
        case "device_id": return r.product==="api" && r.device_id==="api" ? "第三方客户端" : esc(label(key,r.device_id));
        case "client": return esc(clientLabel(r));
        case "product": return esc(product(r));
        case "endpoint": return esc(endpoint(r));
        case "original_port": return port(r);
        case "result": return badge(r);
        case "latency_ms": return elapsed(r);
        case "first_response_ms": return firstTime(r);
        case "first_text_ms": return durationText(firstBodyText(r),useElapsedRate(r));
        case "tps": return visibleRate(r) ? `<span class="rec-visible-rate">正文 ${speed(r)}</span>` : speed(r);
        case "model": return custom?esc(r.model||responseModel(r)||"—"):modelInlineHTML(r,"未知");
        case "service_tier": return tierChip(r);
        case "rate": return localEstimate(r)?"未上报":metered(r)?cacheCell(r):"—";
        case "estimated_usd": return !metered(r)?"—":localEstimate(r)?"未计入":cost(r.estimated_usd);
        case "saved_usd": return !r.input_tokens?"—":r.cached_tokens==null?(cacheNotApplicable(r)?"不适用":"未上报"):cost(r.saved_usd);
        case "total": return mark(r)+count(shownTotal(r));
        case "input_tokens": return metered(r)?mark(r)+count(tokensOf(r,key)):"—";
        case "output_tokens": {
          if (!metered(r)) return "—";
          const split=outputParts(r), n=mark(r)+count(tokensOf(r,key));
          if (custom || !split) return n;
          const tip=`总输出 ${fmtNumber(r.output_tokens)} · 思考 ${fmtNumber(split[0])} · 正文 ${fmtNumber(split[1])} Token`;
          return `<span class="rec-output" title="${esc(tip)}">${n}<small class="rec-output-parts">思考 ${count(split[0])} · 正文 ${count(split[1])}</small></span>`;
        }
        case "cached_tokens":
          if(localEstimate(r))return '<span class="muted">未上报</span>';
          if (!custom && (r.product==="claude" || r.surface==="claude")) {
            const written=r.snapshot?.cache_write_tokens;
            const amount=n=>n==null?"—":count(n);
            const full=n=>n==null?"未上报":fmtNumber(n)+" Token";
            const tip=`缓存读取 ${full(r.cached_tokens)} · 缓存写入 ${full(written)}`;
            return `<span class="rec-output rec-cache-io" title="${esc(tip)}" aria-label="${esc(tip)}">读 ${amount(r.cached_tokens)} <small class="rec-cache-write">写 ${amount(written)}</small></span>`;
          }
          if(r.cached_tokens==null)return `<span class="muted">${cacheNotApplicable(r)?"不适用":"未上报"}</span>`;
          return count(r.cached_tokens)+(custom||enabled.includes("rate")?"":` <small class="rec-cache${r.cached_tokens && reportedInput(r)?" is-hit":""}">${cacheCell(r,true)}</small>`);
        default: return esc(label(key,r[key]));
      }
    }
    function logColumns(rows,hasClaude){
      const glyph = {model:"stack",quota:"clock",dot:"grid",voice:"mic",catalog:"audit",connector:"key",connection:"activity",account:"user",other:"globe"};
      const f = state.filters, fields = [["时间",timeCell]];
      if (admin) fields.push(["用户",r=>cell(r,"employee_id")]);
      fields.push(["订阅",r=>cell(r,"subscription_label"),"subscription_label"]);
      if (!admin&&!local) fields.push(["设备",r=>cell(r,"device_id")]);
      switch(f.kind){
        case "quota": {
          if(admin) fields.push(["账号",r=>cell(r,"upstream_account_id")]);
          const windows = new Set();
          for(const r of rows) for(const w of r.snapshot?.windows || []) if(w.kind==="main") windows.add(w.limit_window_seconds);
          for(const seconds of [...windows].sort((a,b)=>a-b).slice(0,2)){
            fields.push([quotaWindowLabel(seconds)+"剩余",r=>{
              const w = r.snapshot?.windows?.find(x=>x.kind==="main"&&x.limit_window_seconds===seconds);
              return w ? bar(w) : (r.result==="success"?"未记录":"—");
            },seconds===604800?"quota_week":"quota_short"]);
          }
          if(!windows.size) fields.push(["查询时快照",r=>esc(summary(r))]);
          fields.push(["下次重置",r=>{
            const [next] = (r.snapshot?.windows||[]).map(w=>w.reset_at).filter(Boolean).sort((a,b)=>Date.parse(a)-Date.parse(b));
            return next ? esc(day(next)+" "+shortTime(next).slice(0,5)) : "—";
          }]);
          break;
        }
        case "model": fields.push(["应用",r=>cell(r,"product")],["接口",r=>cell(r,"endpoint")],["模型",r=>cell(r,"model"),"model"],["用量或原因",r=>metered(r)?mark(r)+tokenCount(shownTotal(r)):esc(summary(r))]); break;
        case "catalog": fields.push(["返回模型数",r=>r.snapshot?.model_count == null?"未记录":fmtNumber(r.snapshot.model_count)],["HTTP",r=>esc(code(r))]); break;
        case "account": fields.push(["订阅类型",r=>esc((typeof planLabel === "function" ? planLabel(r.snapshot?.plan_type) : r.snapshot?.plan_type)||"未记录")],["HTTP",r=>esc(code(r))]); break;
        case "connection":
          fields.push(["连接来源",r=>esc(operations[r.operation]||product(r))],["握手响应",r=>esc(code(r))]);
          if(rows.some(r=>diagnosis(r))) fields.push(["握手说明",r=>esc(diagnosis(r)?.[0]||"—")]);
          break;
        case "voice": case "connector": case "dot":
          fields.push(["操作类型",r=>esc(operations[r.operation]||kind(r))],["HTTP",r=>esc(code(r))]);
          if(f.kind==="dot")fields.push(["用量",r=>metered(r)?mark(r)+tokenCount(shownTotal(r))+" Token":"—"]);
          if(rows.some(r=>tones[r.result]==="err"||tones[r.result]==="warn"))fields.push(["异常摘要",r=>esc(diagnosis(r)?.[0]||"—")]);
          break;
        default: fields.push(["请求类型",r=>`<span class="rec-kind">${icon(glyph[r.kind],16)}${esc(kind(r))}</span>`],["返回摘要",r=>summaryHTML(r)]);
      }
      fields.push(["结果",r=>badge(r)]);
      if(!f.kind || f.kind==="model" || f.kind==="dot" || rows.some(metered)){
        if (rows.some(r=>r.service_tier || r.snapshot?.service_tier || r.requested_service_tier || r.snapshot?.requested_service_tier)) {
          fields.push([controls.service_tier,r=>tierChip(r),"service_tier"]);
        }
        for(const k of ["input_tokens","output_tokens","rate","estimated_usd","first_response_ms","first_text_ms","latency_ms","tps"]) fields.push([controls[k],r=>cell(r,k),k]);
      }else fields.push([f.kind==="connection"?"握手耗时":"总耗时",elapsed]);
      const aliases={"账号":"upstream_account_id","握手响应":"http_status","查询时快照":"summary","用量或原因":"summary","连接来源":"operation","握手说明":"diagnostic","用量":"total","握手耗时":"latency_ms"};
      return fields.map(([label,render,k])=>[label,render,k||aliases[label]||Object.keys(logs).find(key=>logs[key]===label)]);
    }
    const inactive=new Set();
    function releaseBackground(){
      for(const node of inactive)node.inert=false;
      inactive.clear();
    }
    function syncDrawer(panel,width){
      const modal=!panel.hidden && width<=925;
      if(modal) {
        // A fixed drawer covers both the table and external navigation.
        // Leave any controls already made inert by another action alone.
        if(!inactive.size){
          for(let node=panel;node && node!==document.body;node=node.parentElement){
            for(const sibling of node.parentElement.children){
              if(sibling===node || sibling.inert || sibling.matches("script,style,dialog,#toasts") || !(sibling instanceof HTMLElement))continue;
              sibling.inert=true;
              inactive.add(sibling);
            }
          }
        }
        panel.tabIndex=-1;
        panel.setAttribute("role","dialog");
        panel.setAttribute("aria-modal","true");
        if(!panel.contains(document.activeElement)) panel.querySelector('[data-rec="close"]')?.focus({preventScroll:true});
      } else {
        releaseBackground();
        panel.removeAttribute("tabindex");
        panel.removeAttribute("role");
        panel.removeAttribute("aria-modal");
      }
    }
    function syncSelection(){
      const active=state.selected;
      const target=q(".rec-scroll");
      const selected=active && target.querySelector(`[data-record="${CSS.escape(active.id)}"]`);
      const prev=target.querySelector('[data-record][aria-expanded=true]');
      if(prev && prev!==selected) prev.setAttribute("aria-expanded","false");
      if(selected && selected!==prev)selected.setAttribute("aria-expanded","true");
      if(usage()){
        const existing=target.querySelector(".rec-expanded");
        const activeEntityKey=active?entitySignature([active]):"";
        if(!selected || existing?.previousElementSibling!==selected || existing?.recordKey!==selected.recordKey || existing?.entityKey!==activeEntityKey)existing?.remove();
        if(selected && !selected.nextElementSibling?.classList.contains("rec-expanded")){
          selected.insertAdjacentHTML("afterend",`<tr class="rec-expanded"><td colspan="${selected.cells.length}">${receipt(active)}</td></tr>`);
          selected.nextElementSibling.recordKey=selected.recordKey;
          selected.nextElementSibling.entityKey=activeEntityKey;
        }
        return;
      }
      const panel=q(".rec-panel");
      panel.hidden=!active;
      q(".rec-body").classList.toggle("rec-split",!!active);
      if (!active) {
        panel.replaceChildren();
        delete panel.dataset.id;
        delete panel.recordKey;
      } else if (panel.dataset.id!==active.id || panel.recordKey!==selected?.recordKey || panel.entityKey!==entitySignature([active])) {
        const same=panel.dataset.id===active.id;
        const top=same?panel.scrollTop:0;
        const tech=same && panel.querySelector(".rec-tech")?.open;
        const focus=same && panel.contains(document.activeElement) && (document.activeElement.dataset.rec||"summary");
        panel.innerHTML=inspector(active);
        panel.dataset.id=active.id;
        panel.recordKey=selected?.recordKey;
        panel.entityKey=entitySignature([active]);
        if(tech)panel.querySelector(".rec-tech").open=true;
        if(focus)panel.querySelector(focus==="summary"?focus:`[data-rec="${CSS.escape(focus)}"]`)?.focus({preventScroll:true});
        panel.scrollTop=top;
      }
      syncDrawer(panel,chartWidth||host.clientWidth);
    }
    function updateHTML(node,html){
      if(node.renderedHTML===html)return;
      node.innerHTML=html;
      node.renderedHTML=html;
    }
    function updateFooter(d){
      const footer=q(".rec-footer");
      if(!footer.firstElementChild)footer.innerHTML=`<span>共 <b id="auditCount"></b> 条</span>
        <div>${button("prev","‹","icon-btn",'aria-label="上一页"')}
        <span class="rec-page" aria-live="polite" aria-atomic="true"></span>${button("next","›","icon-btn",'aria-label="下一页"')}
        <select aria-label="每页条数" id="audLimit">${options({20:"每页 20 条",50:"每页 50 条",100:"每页 100 条",200:"每页 200 条"},state.limit)}</select></div>`;
      const pages=Math.max(1,Math.ceil((d?.total||0)/state.limit));
      updateHTML(q("#auditCount"),d?fmtNumber(d.total):"—");
      updateHTML(q(".rec-page"),d?`${state.page} / ${pages}`:"—");
      q('[data-rec="prev"]').disabled=!d || state.page<=1;
      q('[data-rec="next"]').disabled=state.page>=pages;
      if(Number(q("#audLimit").value)!==state.limit)q("#audLimit").value=state.limit;
    }
    function renderRows(){
      entities = buildEntities();
      syncEntitySelects();
      const d = state.data, rows = enabled.length ? d?.rows || [] : [], target = q(".rec-scroll");
      const left = target.scrollLeft;
      const hasClaude=state.filters.product==="claude" || rows.some(claudeTiming);
      const fields = usage()||custom?Object.entries(choices()).filter(([k])=>enabled.includes(k)).map(([k,name])=>[hasClaude && k==="cached_tokens"?"缓存读 / 写":name,r=>cell(r,k),k]):logColumns(rows,hasClaude);
      if(!usage()&&!custom){
        enabled=fields.map(field=>field[2]).filter(Boolean);
        syncChecks();
      }
      const head = fields.map(([title])=>`<th scope="col">${esc(title)}</th>`).join("");
      let table=target.querySelector("table");
      if(!table || table.headerHTML!==head){
        target.innerHTML=`<table id="${usage()?"tblRecords":"tblAudit"}"><thead><tr>${head}</tr></thead><tbody></tbody></table>`;
        table=target.querySelector("table");
        table.headerHTML=head;
      }
      // A table belongs to one filter and one set of entity labels. Precision
      // and the current local calendar day also affect the displayed cells.
      const format=day(Date.now())+"|"+state.exact+"|"+custom+"|"+fields.map(field=>field[2]).join(",")+"|"+entitySignature(rows);
      const formatChanged=table.rowFormat!==format;
      table.rowFormat=format;
      const body=table.tBodies[0];
      const old=new Map(Array.from(body.querySelectorAll("tr[data-record]"),tr=>[tr.dataset.record,tr]));
      const fresh=document.createDocumentFragment();
      const existing=body.querySelector(".rec-expanded");
      const focused=document.activeElement;
      let cursor=body.firstElementChild;
      for (const row of rows){
        let tr=old.get(row.id);
        const recordKey=JSON.stringify(row);
        if(!tr){
          tr=document.createElement("tr");
          tr.tabIndex=0;
          tr.dataset.record=row.id;
          tr.setAttribute("aria-expanded","false");
        }
        if(formatChanged || tr.recordKey!==recordKey){
          tr.innerHTML=fields.map(([title,fn,key])=>{
            let tip="";
            if(key==="employee_id"||key==="upstream_account_id") tip=labelTitle(key,row[key]);
            else if(key==="device_id") tip=row.product==="api"&&row.device_id==="api"?"第三方客户端":labelTitle(key,row[key]);
            else if(key==="client") tip=clientLabel(row);
            else if(key==="product") tip=product(row);
            else if(key==="endpoint") tip=endpoint(row);
            else if(key==="model"||title==="模型") tip=modelTooltip(row);
            else if(key==="upstream_send_ms")tip="最后一次上游请求从发出到写完的时间，含连接建立。";
            else if(key==="upstream_headers_ms")tip="最后一次请求写完后，等到上游返回响应头的时间。";
            else if(key==="upstream_body_bytes")tip="最后一次上游请求的正文大小，压缩时按压缩后体积计算。";
            else if(key==="upload_retry")tip="首次上传中断并确认正文未传完后，在原订阅补传的次数。";
            else if(key==="first_response_ms") tip="网关收到上游首响应的耗时。"+elapsedRateNote(row);
            else if(key==="first_text_ms") tip="收到第一段可见正文的耗时。"+elapsedRateNote(row);
            else if(key==="tps") tip=elapsedRateNote(row)||"输出 TPS 按上游实报输出量计算。";
            else if(title==="返回摘要") tip=summary(row);
            else if(title==="用户") tip=labelTitle("employee_id",row.employee_id);
            else if(title==="账号") tip=labelTitle("upstream_account_id",row.upstream_account_id);
            const tipAttr=tip?` title="${esc(tip)}"`:"";
            const cellLabel=key==="tps" && visibleRate(row)?"正文 TPS":title;
            return `<td data-label="${esc(cellLabel)}" data-field="${esc(key||"")}" class="${Object.prototype.hasOwnProperty.call(controls,key)?"rec-num":""}"${tipAttr}>${fn(row)}</td>`;
          }).join("");
          tr.recordKey=recordKey;
        }
        if(!cursor)fresh.append(tr);
        else if(cursor!==tr) body.insertBefore(tr,cursor);
        else cursor=cursor.nextElementSibling;
        if(cursor && cursor===existing)cursor=cursor.nextElementSibling;
        old.delete(row.id);
      }
      for(const tr of old.values())tr.remove();
      body.append(fresh);
      target.querySelector(".rec-empty")?.remove();
      table.hidden=!fields.length;
      if(!fields.length)target.insertAdjacentHTML("beforeend",`<div class="rec-empty rec-no-cols"><span>尚未选择展示字段</span>${button("columns-open","选择列")}${button("defaults","恢复默认列","btn ghost")}</div>`);
      else if(!rows.length)target.insertAdjacentHTML("beforeend",`<p class="rec-empty">${d?"当前筛选范围暂无"+titles[view]+"，可调整时间或重置筛选。":"暂无可显示的数据。"}</p>`);
      if(state.selected)state.selected=rows.find(r=>r.id===state.selected.id)||null;
      syncSelection();
      if(focused!==document.activeElement && body.contains(focused))focused.focus({preventScroll:true});
      target.scrollLeft=left;
      updateFooter(d);
      const stats=d?.totals;
      const nReported=Number(stats?.metered_requests||0), nLocal=Number(stats?.local_requests||0);
      q(".rec-counts").textContent=stats?`上游实报 ${fmtNumber(nReported)} · 本地估算 ${fmtNumber(nLocal)}${usage()?"":" · 其他 "+fmtNumber(Math.max(0,d.total-nReported-nLocal))}`:"";
      const coverage=!usage() || !stats?.metered_requests ? "" :
        cacheRateNote(stats,state.exact)+"。命中率按有效缓存读取总量除以同批请求的输入总量计算。未上报的请求不计入分母。";
      const note=(d?.totals?.local_requests?`本地估算 ${fmtNumber(d.totals.local_requests)} 次，输入 ${fmtNumber(d.totals.local_input_tokens)}、输出 ${fmtNumber(d.totals.local_output_tokens)} Token。`:"")+
        (rows.some(metered)?"Token 前的 ≈ 表示可见文字估算，不计入实报、金额及缓存率。首响应计至网关收到上游响应，首正文计至第一个可见的字。实报 TPS 通常按输出量除以首响应后的时间计算。正文 TPS 按可见输出量除以首正文至结束的时间估算，计时不足显示 —。 ":"")+
        (hasClaude?"Claude 首响应后的间隔不超过总耗时的 10% 时，标有「均」的速度按全程耗时计算。 ":"")+
        (d?.history_limited?"日志已达到保留上限，较早的记录可能缺失。 ":"")+
        (stats?.output_split_reports?"输出分项合计 "+outputBreakdown(stats,state.exact)+" Token。":"")+coverage+
        (usage()?"输入已包含缓存读取。金额按 API 参考价估算，未定价的模型或档位不计入金额。":"仅记录安全摘要。未记录的历史数据不会使用当前结果补填。")+
        "速度列按请求档位显示 API 等效倍率，金额已包含倍率。回执只作核对，套餐点数单独估算。未上报用量的请求不计费。";
      if(q(".rec-footnote").textContent!==note)q(".rec-footnote").textContent=note;
      if(usage()){
        const t = d?.totals;
        updateHTML(q(".rec-stats"),!t?"":[["计量请求",fmtNumber(nReported+nLocal)],[nLocal?(nReported?"实报 + 估算 Token":"可见文字估算 Token"):"总 Token",tokenBreakdown(t,state.exact)],["缓存命中率",cacheRate(t)],
          [t.priced_tokens<total(t)?"API 等效金额（部分）":"API 等效金额",estimate(t)],["缓存节省",t.priced_cache_reports?usageMoney(t.saved_usd):"—"]]
          .map(([k,v])=>`<div><span>${k}</span><strong>${v}</strong></div>`).join("")+tierTotals(t));
      }
      if (Array.isArray(d?.models)) {
        state.models = d.models;
      } else if (d && !("models" in d)) {
        state.models = [...new Set(rows.map(r=>r.model).filter(Boolean))].sort((a,b)=>a.toLowerCase().localeCompare(b.toLowerCase()));
      }
      const modelEl = q("#audModel");
      if (modelEl) {
        const keep = modelEl.value;
        const entries = {"":"全部模型",...modelOptions()};
        if (keep && !Object.prototype.hasOwnProperty.call(entries,keep)) {
          entries[keep] = keep === "unpriced" ? "未定价模型" : keep;
        }
        updateHTML(modelEl, options(entries, keep));
        if (modelEl.value !== keep) modelEl.value = keep;
      }
      syncAppliedFilters();
      syncExport();
      drawBuckets();
    }
    let displayedBins = [];
    function drawBuckets(){
      const area = q(".rec-chart"), source = state.data?.buckets;
      if(!area||area.hidden) return;
      if(!source?.length) {displayedBins=[];updateHTML(area,"");return;}
      const group = innerWidth>980 ? 1 : Math.ceil(source.length/Math.max(1,Math.floor(area.clientWidth/44)));
      const bins = [];
      for (let i=0;i<source.length;i+=group) {
        const bucket={start:source[i].start,count:0,errors:0};
        for(const part of source.slice(i,i+group)){
          bucket.count+=part.count;
          bucket.errors+=part.errors;
        }
        bins.push(bucket);
      }
      displayedBins=bins;
      const max = Math.max(1,...bins.map(b=>b.count));
      updateHTML(area,'<div class="rec-bars" aria-label="选择时段">'+bins.map((b,i)=>{
        const title=`${stamp(b.start)} 起 · ${b.count} 次请求 · ${b.errors} 次异常`;
        const height = b.count ? Math.max(4,b.count/max*44) : 1;
        return `<button type="button" data-bin="${i}" title="${esc(title)}" aria-label="${esc(title)}"><svg viewBox="0 0 20 48" preserveAspectRatio="none" aria-hidden="true"><rect x="3" y="${48-height}" width="14" height="${height}" rx="1"/>${b.errors?`<rect class="rec-errorbar" x="3" width="14" y="${48-height}" height="${Math.max(3,height*b.errors/b.count)}"/>`:""}</svg></button>`;
      }).join("")+`</div><div class="rec-axis"><span>${esc(stamp(state.data.since))}</span><span>点选或拖动查看区间</span><span>${esc(stamp(state.data.until))}</span></div>`);
    }
    let chartWidth=0;
    new ResizeObserver(([entry])=>{
      if(view&&entry.contentRect.width!==chartWidth){
        chartWidth=entry.contentRect.width;
        syncFilters(chartWidth);
        syncDrawer(q(".rec-panel"),chartWidth);
        drawBuckets();
      }
    }).observe(host);
    function interval(){
      if(state.range==="custom")return {since:state.filters.since,until:state.filters.until};
      if(state.range==="24")return {};
      const now = Date.now();
      return {since:new Date(now-Number(state.range)*3600000).toISOString(),until:new Date(now).toISOString()};
    }
    function schedule(){
      clearTimeout(timer);
      if(state?.auto && view && !controller && !document.hidden){
        const delay=[15,15,30,60][Math.min(3,state.failures||0)];
        timer=setTimeout(()=>{
          if(window.getSelection()?.toString() || drag!=null) schedule();
          else refresh(true);
        },delay*1000);
      }
    }
    function syncExport(){
      const blocked=!!state.failures || !!state.pending || !state.data?.rows?.length || host.hasAttribute("aria-busy");
      for(const b of host.querySelectorAll(".rec-exports button"))b.disabled=blocked;
    }
    function notice(text,action=""){
      const status=q(".rec-status");
      if((status.firstChild?.nodeValue||"")===text && (status.querySelector("button")?.dataset.rec||"")===action)return;
      // Preserve the reading line after the browser's own scroll anchoring.
      const before=status.getBoundingClientRect();
      status.textContent=text;
      if(action)status.insertAdjacentHTML("beforeend",button(action,action==="latest"?"回到最新":"重试","btn ghost small"));
      if(before.bottom<0){
        const shift=status.getBoundingClientRect().bottom-before.bottom;
        if(shift)window.scrollBy({top:shift,behavior:"instant"});
      }
    }
    document.addEventListener("visibilitychange",()=>{if(view)schedule();});
    async function refresh(poll=false,keepRange=false){
      if(!view)return;
      state.page=Math.max(1,Math.trunc(Number(state.page)||1));
      const endpoint=usage()?"usage-records":admin?"audit-logs":"request-logs";
      // An incremental count cannot revalidate stale rows or their totals.
      // Retry the failed page at its original boundary before enabling export.
      const recover=poll && state.failures && state.data;
      const reader=poll && !recover && state.data && state.range!=="custom" && (state.page>1 || state.selected || q(".rec-scroll").getBoundingClientRect().top<0);
      const dates=(recover || keepRange || state.page>1) && state.anchor ? state.anchor : interval();
      const params={...state.filters,...dates,page:state.page,limit:state.limit};
      if(reader){
        // Use the gateway clock for the upper bound. Both limits are inclusive.
        const [whole,fraction=""]=state.anchor.until.slice(0,-1).split(".");
        const ns=Number(fraction.padEnd(9,"0"))+1;
        params.since=ns===1e9 ? new Date(Date.parse(whole+"Z")+1000).toISOString() : whole+"."+String(ns).padStart(9,"0")+"Z";
        delete params.until;
        params.limit=1;
        params.page=1;
      }
      const p=new URLSearchParams();
      if(admin&&!usage())p.set("view","records");
      for(const [k,v] of Object.entries(params)) if(v!=="" && v!=null && v!==false)p.set(k,v);
      const url=base+endpoint+"?"+p;
      if(controller?.url===url && !controller.signal.aborted && !state.reload)return;
      state.reload=false;
      clearTimeout(timer);
      controller?.abort();
      controller=new AbortController();
      controller.url=url;
      const {signal}=controller;
      const ticket=++sequence;
      const first=!state.data;
      const moving=!first && (state.data.page!==state.page || state.data.limit!==state.limit);
      const direction=moving?Math.sign(state.page-state.data.page):0;
      host.setAttribute("aria-busy","true");
      q(".rec-main").toggleAttribute("data-paging",moving);
      q('.rec-actionbar [data-rec="refresh"]').setAttribute("aria-busy",String(!poll && !moving && !first));
      if(!poll && !state.data)notice("正在读取记录…");
      syncExport();
      const y=state.scroll;
      let changed=false, loaded=false;
      try{
        const d=await opt.load(url,{signal});
        if(ticket!==sequence || signal.aborted)return;
        if(!Array.isArray(d?.rows)||!d.totals)throw Error("当前网关未提供逐条记录，请检查版本。");
        state.failures=0;
        if(reader){
          state.pending=d.total;
          notice(d.total?"有 "+fmtNumber(d.total)+" 条新记录":"",d.total?"latest":"");
          return;
        }
        state.pending=0;
        if(moving)state.selected=null;
        retryPage=null;
        if(admin && d.entities && typeof d.entities === "object"){
          serverEntities = d.entities;
          opt.onEntities?.(d.entities);
        }
        state.data=d;
        state.loadedAt=Date.now();
        state.anchor={since:d.since,until:d.until};
        state.stamp=new Date().toLocaleTimeString("zh-CN",{hour12:false});
        if(state.locate)state.selected=d.rows[0]||null;
        notice("");
        changed=true;
        loaded=true;
      }catch(err){
        if(ticket!==sequence || signal.aborted)return;
        if(err.status===401||err.status===403){
          clearTimeout(timer);
          states={logs:init(),usage:init()};
          state=states[view];
          renderShell();
          notice("访问权限已变化，请重新核对账号与设备。","refresh");
          changed=true;
          return;
        }
        state.failures=(state.failures||0)+1;
        const stale=state.data?.rows?.length && (!err.status || err.status>=500 || err.status===429);
        if(stale && moving){
          retryPage={page:state.page,limit:state.limit,keepRange};
          restorePage();
          updateFooter(state.data);
          notice(`第 ${retryPage.page} 页读取失败，仍显示第 ${state.page} 页（每页 ${state.limit} 条）。`,"retry");
        }
        else if(stale)notice("刷新失败，仍显示 "+state.stamp+" 的记录。","refresh");
        else {
          state.data=null;
          state.selected=null;
          changed=true;
          notice(err instanceof TypeError?"网络连接失败，请检查网络。":err.message||"读取失败，请重试。","refresh");
        }
      }finally{
        if(ticket===sequence){
          controller=null;
          host.removeAttribute("aria-busy");
          q(".rec-main").removeAttribute("data-paging");
          q('.rec-actionbar [data-rec="refresh"]').removeAttribute("aria-busy");
          const top=window.scrollY;
          if(changed)renderRows();
          if(poll)window.scrollTo({top,behavior:"instant"});
          else if(moving && loaded){
            // Locate the new first row after the shorter/longer page has laid
            // out. Scrolling the old page first clamps at the old page end.
            const body=q(".rec-body"), row=q("[data-record]");
            if(body.getBoundingClientRect().top<0 || row?.getBoundingClientRect().bottom>innerHeight)
              body.scrollIntoView({block:"start",behavior:"instant"});
            if(document.activeElement===document.body || q(".rec-footer").contains(document.activeElement))
              row?.focus({preventScroll:true});
            // The first card is already focused and tappable. On phones
            // move the page indicator, not the clipped scroll container.
            if(q(".rec-body").clientWidth<=680) motion.enter(q(".rec-page"),direction);
            else motion.enter(q(".rec-scroll"),direction);
          }
          else if(moving){
            q(".rec-status").scrollIntoView({block:"nearest",behavior:"instant"});
            q(".rec-status button")?.focus({preventScroll:true});
          }
          else if(state.locate && state.selected && innerWidth<=680)q(".rec-body").scrollIntoView({block:"start"});
          else if(y)window.scrollTo(0,y);
          if(first && loaded && !poll && q(".rec-body").clientWidth>680)motion.enter(q(".rec-scroll"));
          state.locate=false;
          state.scroll=0;
          syncExport();
          schedule();
        }
      }
    }
    function update(filters,range=state.range){
      if((filters.subscription_id||"")!==(state.filters.subscription_id||""))opt.onSubscription?.(filters.subscription_id||"");
      Object.assign(state,{filters,range,page:1,data:null,selected:null,scroll:0,anchor:null,pending:0,failures:0,reload:true});
      renderShell();
      refresh();
    }
    function filterKey(filters){
      const fields=new URLSearchParams();
      for(const [k,v] of Object.entries(filters)) if(v!=="" && v!=null && v!==false)fields.set(k,v);
      fields.sort();
      return fields.toString();
    }
    function applyFilters(kind=state.filters.kind){
      const data=Object.fromEntries(new FormData(q("#auditForm")));
      if(data.status){
        data.status_min=Number(data.status)*100;
        data.status_max=data.status_min+99;
      }
      delete data.status;
      data.errors_only=q("#audErrorsOnly").checked;
      if(kind)data.kind=kind;
      if(state.range==="custom")Object.assign(data,interval());
      if(state.data && filterKey(data)===filterKey(state.filters))return refresh();
      update(data);
    }
    function dateRange(since,until){
      const a=Date.parse(since),b=Date.parse(until);
      if(!(a<b)||b-a>90*86400000) return toast("请选择有效的时间范围，最长 90 天。","error");
      update({...state.filters,since:new Date(a).toISOString(),until:new Date(b).toISOString()},"custom");
    }
    function selectRow(row){
      const id=row?.id || state.selected?.id;
      const switching=!!state.selected;
      state.selected = state.selected?.id===row?.id ? null : row;
      syncSelection();
      if(!usage()&&state.selected)q('[data-rec="close"]').focus({preventScroll:true});
      else if(id)q(`[data-record="${CSS.escape(id)}"]`)?.focus({preventScroll:true});
      if(state.selected){
        if(usage()){
          const receipt=q(".rec-receipt");
          if(receipt.getBoundingClientRect().top>innerHeight-80)
            receipt.scrollIntoView({block:"nearest",behavior:motion.reduced?"instant":"smooth"});
          motion.enter(receipt);
        }
        else if(switching)motion.enter(q("#auditDetailList"));
        else motion.enter(q(".rec-panel"),1);
      }
    }
    function restorePage(){
      if(state?.data){
        state.page=state.data.page;
        state.limit=state.data.limit;
      }
    }
    function hide(){
      releaseBackground();
      releaseSwipes();
      restorePage();
      ++sequence;
      controller?.abort();
      subscriptionController?.abort();
      controller=null;
      drag=null;
      clearTimeout(timer);
      if(view)state.scroll=window.scrollY;
      view="";
      host.removeAttribute("aria-busy");
      host.replaceChildren();
    }
    function leaveLookup(current){
      const {subscription_id}=current.filters;
      return {...init(),filters:subscription_id?{subscription_id}:{},exact:current.exact,auto:current.auto};
    }
    function show(next,filters){
      if (view)hide();
      view=next;
      loadColumns();
      if(!filters && states[next].filters.id)states[next]=leaveLookup(states[next]);
      const subscription=opt.selectedSubscription?.();
      if(subscription!==undefined){
        if(filters)filters={subscription_id:subscription,...filters};
        else if((states[next].filters.subscription_id||"")!==subscription){
          const prior=states[next];
          states[next]={...init(),range:prior.range,more:prior.more,exact:prior.exact,auto:prior.auto,
            filters:{...prior.filters,subscription_id:subscription}};
        }
      }
      if(filters){
        const {days,...f}=filters;
        states[next]={...init(),filters:f,locate:!!f.id,range:f.since&&f.until?"custom":String((days||1)*24),
          more:!!(f.model||f.service_tier||f.surface||f.device_id||f.sort||f.result||(!usage()&&f.upstream_account_id))};
      }
      state=states[next];
      renderShell();
      if(opt.subscriptions)readSubscriptions();
      if(state.data){
        renderRows();
        if(q(".rec-body").clientWidth>680) motion.enter(q(".rec-scroll"));
      }
      schedule();
      if(!filters && state.data && !state.failures && Date.now()-state.loadedAt<15000){
        if(state.scroll)window.scrollTo(0,state.scroll);
        state.scroll=0;
        return Promise.resolve();
      }
      return refresh(false,!!state.data);
    }
    function pageTo(p,limit=state.limit,keepRange=true){
      const pages=Math.max(1,Math.ceil((state.data?.total||0)/limit));
      const next=Math.min(pages,Math.max(1,Math.trunc(Number(p)||1)));
      if(next===state.page && limit===state.limit && state.data)return;
      state.limit=limit;
      state.page=next;
      state.scroll=0;
      if(state.data)updateFooter(state.data);
      return refresh(false,keepRange);
    }
    host.addEventListener("input",e=>{
      if(!e.target.matches("[data-find-column]"))return;
      const term=e.target.value.trim().toLowerCase();
      for(const group of host.querySelectorAll(".rec-columns fieldset")){
        for(const item of group.querySelectorAll("label")){
          const field=item.querySelector("input");
          item.hidden=term!==""&&!item.textContent.toLowerCase().includes(term)&&!field.value.includes(term);
        }
        group.hidden=!group.querySelector("label:not([hidden])");
      }
    });
    function saveCols(cols,reset=false){
      const valid=Object.keys(choices()).filter(k=>cols.includes(k));
      if(!state)return;
      const storage=storageKey();
      enabled=valid; custom=!reset;
      if(reset)preferences.delete(storage);else preferences.set(storage,valid);
      try{
        if(reset){
          localStorage.removeItem(storage);
          if(usage())localStorage.removeItem(key);
        }else localStorage.setItem(storage,JSON.stringify(valid));
      }catch{/* Storage is optional. */}
      if(reset&&usage())legacy=defaults;
      syncChecks();
      renderRows();
    }
    function syncChecks(){
      for(const input of host.querySelectorAll("[data-col]"))input.checked=enabled.includes(input.value);
      const counter=q("[data-col-count]");
      if(counter)counter.textContent="已选 "+enabled.length+" 项";
    }
    host.addEventListener("change",e=>{
      const el=e.target;
      if(el.matches("[data-col]"))return saveCols([...host.querySelectorAll("[data-col]:checked")].map(b=>b.value));
      switch(el.id){
        case "audSubscription": applyFilters(); q("#audSubscription")?.focus({preventScroll:true}); break;
        case "recExact": state.exact=el.checked; renderRows(); motion.enter(q(".rec-stats"));break;
        case "auditAuto": state.auto=el.checked; schedule();break;
        case "audLimit": pageTo(1,Number(el.value));break;
        case "recRange":{
          if(el.value==="custom"){q(".rec-custom").hidden=false;break;}
          const {since,until,...filters}=state.filters;
          update(filters,el.value);
          break;
        }
      }
    });
    function chooseBins(x,y){
      const bins=displayedBins,first=bins[Math.min(x,y)], last=bins[Math.max(x,y)+1];
      if(!first)return;
      update({...state.filters,since:first.start,until:last?beforeBucket(last.start):state.data.until},"custom");
    }
    let drag=null;
    host.addEventListener("pointercancel",()=>{drag=null;drawBuckets();});
    host.addEventListener("pointerdown",e=>{
      const btn=e.target.closest("[data-bin]");
      if(btn&&e.button===0)drag=Number(btn.dataset.bin);
    });
    host.addEventListener("pointermove",e=>{
      if(drag==null || !e.buttons)return;
      const btn=document.elementFromPoint(e.clientX,e.clientY)?.closest("[data-bin]");
      if(btn)for(const b of host.querySelectorAll("[data-bin]"))b.classList.toggle("marked",(+b.dataset.bin-drag)*(+b.dataset.bin-Number(btn.dataset.bin))<=0);
    });
    document.addEventListener("pointerup",e=>{
      if(drag==null)return;
      const start=drag;
      drag=null;
      const btn=document.elementFromPoint(e.clientX,e.clientY)?.closest("[data-bin]");
      for(const b of host.querySelectorAll(".marked"))b.classList.remove("marked");
      if(btn && +btn.dataset.bin!==start) chooseBins(start,+btn.dataset.bin);
    });
    host.addEventListener("click",e=>{
      const b=e.target.closest("button");
      if(b?.hasAttribute("data-bin"))return chooseBins(+b.dataset.bin,+b.dataset.bin);
      if(b?.hasAttribute("data-kind"))return applyFilters(b.dataset.kind);
      const row=e.target.closest("[data-record]");
      if(!b && row && state.data && !window.getSelection()?.toString())return selectRow(state.data.rows.find(r=>r.id===row.dataset.record));
      if(!b)return;
      switch(b.dataset.rec){
        case "copy": return copyText(b.dataset.id,"已复制请求编号",b);
        case "quota": return opt.quota(state.selected.upstream_account_id);
        case "close": return selectRow(null);
        case "prev": return pageTo(state.page-1);
        case "next": return pageTo(state.page+1);
        case "retry": return pageTo(retryPage.page,retryPage.limit,retryPage.keepRange);
        case "latest":state.page=1;state.selected=null;window.scrollTo(0,0);return refresh();
        case "refresh": return refresh();
        case "exit-locate":
          show(view);
          window.scrollTo(0,0);
          return;
        case "switch-view": {
          const {kind,sort,id,...filters}=state.filters;
          return opt.navigate(usage()?"logs":"usage",{...filters,...state.anchor});
        }
        case "link": {
          const target=usage()?"logs":"usage";
          const id=b.dataset.id;
          if(usage())state.selected=state.data.rows.find(r=>r.id===id);
          return opt.navigate(target,states[target].selected?.id===id?undefined:{id,...state.anchor});
        }
        case "distribution":
          state.distribution=!state.distribution;
          q(".rec-chart").hidden=!state.distribution;
          b.innerHTML=icon("chart",16)+(state.distribution?"收起分布":"时间分布");
          drawBuckets();
          if(state.distribution)motion.enter(q(".rec-chart"));
          return;
        case "more":
          state.more=!state.more;
          q(".rec-extra").hidden=!state.more;
          if(state.more)motion.enter(q(".rec-extra"));
          return b.setAttribute("aria-expanded",String(state.more));
        case "dates":return dateRange(...[...host.querySelectorAll(".rec-custom input")].map(x=>x.value));
        case "reset": state.more=false;return update({},"24");
        case "drop-filter": {
          const filters={...state.filters};
          delete filters[b.dataset.filter];
          if(b.dataset.filter==="status_min") delete filters.status_max;
          update(filters);
          (q(".rec-picked") || q('[data-rec="more"]')).focus({preventScroll:true});
          return;
        }
        case "defaults":saveCols(usage()?defaults:logDefaults,true);q(".rec-columns").open=false;return;
        case "columns-all":return saveCols(Object.keys(choices()));
        case "columns-none":return saveCols([]);
        case "columns-open":e.stopPropagation();q(".rec-columns").open=true; q(".rec-columns summary").focus({preventScroll:true});return;
        case "columns-compact":return saveCols(["time","employee_id","subscription_label","model","result","total","first_response_ms","estimated_usd"]);
        case "CSV": case "JSON":
          q(".rec-exports").open=false;
          return exportRows(state.data.rows,b.dataset.rec.toLowerCase(),view);
      }
    });
    // Inert siblings suppress controls. A focusable ancestor can still take
    // focus when the user presses the dimmed area outside a fixed drawer.
    document.addEventListener("pointerdown",event=>{
      if(!view||!state?.selected||usage()||document.querySelector("dialog[open]"))return;
      const drawer=q('.rec-panel[aria-modal="true"]');
      if(drawer&&!drawer.contains(event.target))event.preventDefault();
    },true);
    host.addEventListener("keydown",e=>{
      if(e.target.matches("[data-kind]") && !e.altKey && !e.ctrlKey && !e.metaKey){
        const tab=e.target;
        const next={ArrowLeft:tab.previousElementSibling,ArrowRight:tab.nextElementSibling,
          Home:tab.parentElement.firstElementChild,End:tab.parentElement.lastElementChild}[e.key];
        if(next){
          e.preventDefault();
          next.focus({preventScroll:true});
          revealTab(next,true);
          return;
        }
      }
      if(e.key==="Tab"){
        const panel=q('.rec-panel[aria-modal=true]');
        if(panel){
          const nodes=Array.from(panel.querySelectorAll('button:not(:disabled),a[href],summary,[tabindex="0"]')).filter(el=>el.getClientRects().length);
          if(nodes.length && ((e.shiftKey && e.target===nodes[0]) || (!e.shiftKey && e.target===nodes[nodes.length-1]) || e.target===panel || !panel.contains(e.target))){
            e.preventDefault();
            (e.shiftKey?nodes[nodes.length-1]:nodes[0]).focus();
          }
        }
      }
      if(e.target.matches("[data-record]") && ["Enter"," "].includes(e.key)){
        e.preventDefault();e.target.click();
      }
    });
    document.addEventListener("keydown",e=>{
      if(!view||e.key!=="Escape"||document.querySelector("dialog[open]"))return;
      const drop=q(".rec-dropdown[open]");
      if(drop){drop.open=false;drop.querySelector("summary")?.focus({preventScroll:true})}
      else if(state.selected)selectRow(null);
    });
    document.addEventListener("click",e=>{
      if(!view)return;
      for(const d of host.querySelectorAll(".rec-dropdown[open]"))if(!d.contains(e.target))d.open=false;
    });
    return {
      show,hide,refresh,
      syncEntities(){
        if(!view)return;
        entities=buildEntities();
        syncEntitySelects();
        if(state?.data)renderRows();
      },
      invalidate(){for(const s of Object.values(states))s.loadedAt=0;},
      focus:()=>q("#audSearch")?.focus(),
      clear(){hide();states={logs:init(),usage:init()};state=entities=serverEntities=null;subscriptions={};}
    };
  }
  return {mount,summary,outcome,kind,detail,hasModelMismatch,modelHTML:modelInlineHTML,modelTitle:modelTooltip,localEstimate,shownTotal,isReport,tierTotals};
})();
