/**
 * UUID 格式正则表达式，用于校验路径参数防止路径遍历攻击
 */
const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/**
 * 验证 ID 是否为有效的 UUID 格式
 * @param id 要验证的 ID
 * @param label ID 的描述（如 '证书ID'、'根证书ID'）
 * @returns 如果无效，返回错误响应对象；如果有效，返回 null
 */
export function validateId(id: string | undefined, label: string = 'ID'): { success: false; message: string } | null {
  if (!id) {
    return { success: false, message: `缺少${label}` };
  }
  if (!UUID_REGEX.test(id)) {
    return { success: false, message: `无效的${label}格式` };
  }
  return null;
}
