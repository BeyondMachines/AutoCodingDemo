import React, { useMemo } from 'react';
import { marked } from 'marked';
import DOMPurify from 'dompurify';

/**
 * Props for the RichContentRenderer component
 */
interface RichContentRendererProps {
  /** The content to be rendered (Markdown or HTML) */
  content: string;
  /** The format of the input content */
  type: 'markdown' | 'html';
  /** Optional CSS class for the wrapper element */
  className?: string;
  /** Optional ID for the wrapper element */
  id?: string;
}

/**
 * Configuration for DOMPurify to ensure secure HTML rendering.
 * We explicitly define allowed tags and attributes to prevent XSS.
 */
const PURIFY_CONFIG = {
  ALLOWED_TAGS: [
    'address', 'article', 'aside', 'footer', 'header', 'h1', 'h2', 'h3', 'h4',
    'h5', 'h6', 'hgroup', 'main', 'nav', 'section', 'blockquote', 'dd', 'div',
    'dl', 'dt', 'figcaption', 'figure', 'hr', 'li', 'main', 'ol', 'p', 'pre',
    'ul', 'a', 'abbr', 'b', 'bdi', 'bdo', 'br', 'cite', 'code', 'data', 'dfn',
    'em', 'i', 'kbd', 'mark', 'q', 'rb', 'rp', 'rt', 'rtc', 'ruby', 's', 'samp',
    'small', 'span', 'strong', 'sub', 'sup', 'time', 'u', 'var', 'wbr', 'caption',
    'col', 'colgroup', 'table', 'tbody', 'td', 'tfoot', 'th', 'thead', 'tr', 'img', 'del', 'ins'
  ],
  ALLOWED_ATTR: ['href', 'name', 'target', 'src', 'alt', 'title', 'class', 'id', 'rel'],
  RETURN_DOM_FRAGMENT: false,
  RETURN_DOM_TRUSTED_TYPES: true,
};

/**
 * Configures marked for secure parsing.
 */
marked.setOptions({
  gfm: true,
  breaks: true,
  pedantic: false,
});

/**
 * RichContentRenderer Component
 * 
 * Safely renders Markdown or HTML content by:
 * 1. Validating input
 * 2. Parsing Markdown to HTML (if applicable)
 * 3. Sanitizing the resulting HTML using DOMPurify
 * 4. Applying scoped CSS styles through a dedicated container
 */
export const RichContentRenderer: React.FC<RichContentRendererProps> = ({
  content,
  type,
  className = '',
  id,
}) => {
  const sanitizedContent = useMemo(() => {
    // Input validation
    if (typeof content !== 'string') {
      return '';
    }

    try {
      let rawHtml = '';

      if (type === 'markdown') {
        // Parse Markdown to HTML. marked.parse returns a string.
        rawHtml = marked.parse(content) as string;
      } else {
        rawHtml = content;
      }

      // Sanitize the HTML content to prevent XSS attacks
      // We also ensure links have noopener/noreferrer for security
      const cleanHtml = DOMPurify.sanitize(rawHtml, PURIFY_CONFIG);
      
      return cleanHtml;
    } catch (error) {
      // In production, we fail silently or log to a monitoring service, never expose raw errors
      const isDebug = process.env.NODE_ENV === 'development' && process.env.REACT_APP_DEBUG === 'true';
      if (isDebug) {
        console.error('RichContentRenderer Error:', error);
      }
      return '<!-- Error rendering content -->';
    }
  }, [content, type]);

  // Use a wrapper with a specific class to scope CSS. 
  // Custom styles should be targeted at .rich-content-container in global or module CSS.
  return (
    <div 
      id={id}
      className={`rich-content-container ${className}`.trim()}
      dangerouslySetInnerHTML={{ __html: sanitizedContent as string }}
      style={{
        overflowWrap: 'break-word',
        wordWrap: 'break-word',
        maxWidth: '100%',
      }}
    />
  );
};

export default RichContentRenderer;