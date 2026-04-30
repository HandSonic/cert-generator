/**
 * UUID 格式校验正则
 */
export const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/**
 * 验证 ID 是否为有效的 UUID 格式，防止路径遍历攻击
 * 使用类型守卫确保通过验证后 id 为 string 类型
 * @param id 待验证的 ID
 * @returns 如果 ID 格式无效，返回错误响应对象；否则返回 null
 */
export function validateId(id: string | undefined): { success: false; message: string } | null {
  if (!id) {
    return { success: false, message: '缺少ID参数' };
  }
  if (!UUID_REGEX.test(id)) {
    return { success: false, message: '无效的ID格式' };
  }
  return null;
}

/**
 * 验证 ID 并返回有效的 ID 字符串，或在验证失败时返回错误响应
 * @param id 待验证的 ID
 * @returns [有效ID, null] 或 [undefined, 错误响应]
 */
export function validateAndGetId(id: string | undefined): [string, null] | [undefined, { success: false; message: string }] {
  if (!id) {
    return [undefined, { success: false, message: '缺少ID参数' }];
  }
  if (!UUID_REGEX.test(id)) {
    return [undefined, { success: false, message: '无效的ID格式' }];
  }
  return [id, null];
}
