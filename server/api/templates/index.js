import { defineEventHandler } from 'h3';
import { certificateTemplates } from '../../utils/certificate-templates';

export default defineEventHandler(() => ({
  success: true,
  templates: certificateTemplates
}));
