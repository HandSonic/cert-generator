import { defineEventHandler, getRouterParam } from 'h3';
import { getCertificateTemplate } from '../../utils/certificate-templates';

export default defineEventHandler(async (event) => {
  try {
    const id = getRouterParam(event, 'id');
    
    if (!id) {
      return {
        success: false,
        message: '未提供模板ID'
      };
    }
    
    const template = getCertificateTemplate(id);
    
    if (!template) {
      return {
        success: false,
        message: '未找到指定的模板'
      };
    }
    
    return {
      success: true,
      template
    };
    
  } catch (error) {
    return {
      success: false,
      message: error.message
    };
  }
});
