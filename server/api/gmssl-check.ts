import { checkGmSSLAvailability } from '../utils/certificate';

export default defineEventHandler(async (event) => {
  try {
    const result = await checkGmSSLAvailability();
    
    return {
      success: true,
      ...result
    };
  } catch (error: any) {
    return {
      success: false,
      available: false,
      error: error.message
    };
  }
}); 