import React, { useState, useEffect, useCallback, useMemo } from 'react';
import { useEditor, EditorContent } from '@tiptap/react';
import StarterKit from '@tiptap/starter-kit';
import { Markdown } from 'tiptap-markdown';
import DOMPurify from 'dompurify';

/**
 * RichTextEditor Component
 * 
 * A reusable, secure, and production-ready rich text editor supporting 
 * both Markdown and HTML formats with a toggle for raw source editing.
 */

export type EditorFormat = 'html' | 'markdown';

interface RichTextEditorProps {
  value: string;
  onChange: (content: string) => void;
  format?: EditorFormat;
  label?: string;
  className?: string;
  placeholder?: string;
  disabled?: boolean;
}

const RichTextEditor: React.FC<RichTextEditorProps> = ({
  value,
  onChange,
  format = 'markdown',
  label,
  className = '',
  placeholder = 'Start typing...',
  disabled = false,
}) => {
  const [isSourceMode, setIsSourceMode] = useState(false);
  const [internalFormat, setInternalFormat] = useState<EditorFormat>(format);

  // Configure TipTap editor
  const editor = useEditor({
    extensions: [
      StarterKit.configure({
        codeBlock: true,
        heading: { levels: [1, 2, 3] },
      }),
      Markdown.configure({
        html: true,
        tightLists: true,
        bulletListMarker: '-',
      }),
    ],
    content: value,
    editable: !disabled,
    onUpdate: ({ editor }) => {
      const output = internalFormat === 'markdown' 
        ? editor.getMarkdown() 
        : editor.getHTML();
      
      // Sanitization step for HTML to prevent XSS
      const safeOutput = internalFormat === 'html' 
        ? DOMPurify.sanitize(output) 
        : output;
        
      onChange(safeOutput);
    },
  });

  // Sync internal value when external value changes (programmatic updates)
  useEffect(() => {
    if (editor && value !== (internalFormat === 'markdown' ? editor.getMarkdown() : editor.getHTML())) {
      editor.commands.setContent(value, false);
    }
  }, [value, editor, internalFormat]);

  const toggleSourceMode = useCallback(() => {
    setIsSourceMode((prev) => !prev);
  }, []);

  const handleFormatToggle = useCallback(() => {
    const newFormat = internalFormat === 'markdown' ? 'html' : 'markdown';
    setInternalFormat(newFormat);
    
    if (editor) {
      const currentContent = editor.getHTML();
      // Force refresh of output format through onChange
      const output = newFormat === 'markdown' ? editor.getMarkdown() : currentContent;
      onChange(newFormat === 'html' ? DOMPurify.sanitize(output) : output);
    }
  }, [internalFormat, editor, onChange]);

  const handleRawChange = (e: React.ChangeEvent<HTMLTextAreaElement>) => {
    const val = e.target.value;
    const sanitizedVal = internalFormat === 'html' ? DOMPurify.sanitize(val) : val;
    onChange(sanitizedVal);
    if (editor) {
      editor.commands.setContent(sanitizedVal, false);
    }
  };

  // Memoized toolbar component to prevent unnecessary re-renders
  const Toolbar = useMemo(() => {
    if (!editor) return null;

    return (
      <div style={{ 
        display: 'flex', 
        gap: '8px', 
        padding: '8px', 
        borderBottom: '1px solid #e2e8f0',
        backgroundColor: '#f8fafc',
        flexWrap: 'wrap',
        alignItems: 'center'
      }}>
        <button
          type="button"
          onClick={() => editor.chain().focus().toggleBold().run()}
          disabled={isSourceMode || !editor.can().chain().focus().toggleBold().run()}
          style={{ fontWeight: editor.isActive('bold') ? 'bold' : 'normal', padding: '4px 8px' }}
        >
          B
        </button>
        <button
          type="button"
          onClick={() => editor.chain().focus().toggleItalic().run()}
          disabled={isSourceMode || !editor.can().chain().focus().toggleItalic().run()}
          style={{ fontStyle: editor.isActive('italic') ? 'italic' : 'normal', padding: '4px 8px' }}
        >
          I
        </button>
        <button
          type="button"
          onClick={() => editor.chain().focus().toggleCodeBlock().run()}
          disabled={isSourceMode}
          style={{ backgroundColor: editor.isActive('codeBlock') ? '#cbd5e1' : 'transparent', padding: '4px 8px' }}
        >
          Code
        </button>
        
        <div style={{ flexGrow: 1 }} />

        <select 
          value={internalFormat} 
          onChange={handleFormatToggle}
          style={{ padding: '4px', fontSize: '12px' }}
        >
          <option value="markdown">Markdown</option>
          <option value="html">HTML</option>
        </select>

        <button
          type="button"
          onClick={toggleSourceMode}
          style={{ 
            fontSize: '12px', 
            padding: '4px 8px', 
            backgroundColor: isSourceMode ? '#64748b' : '#e2e8f0',
            color: isSourceMode ? 'white' : 'black',
            borderRadius: '4px',
            border: '1px solid #94a3b8'
          }}
        >
          {isSourceMode ? 'View Visual' : 'View Source'}
        </button>
      </div>
    );
  }, [editor, isSourceMode, internalFormat, handleFormatToggle, toggleSourceMode]);

  return (
    <div className={`rich-text-editor-container ${className}`} style={{ 
      border: '1px solid #e2e8f0', 
      borderRadius: '6px', 
      overflow: 'hidden',
      display: 'flex',
      flexDirection: 'column',
      minHeight: '200px'
    }}>
      {label && <label style={{ padding: '8px 12px', fontWeight: 600, fontSize: '14px', borderBottom: '1px solid #e2e8f0' }}>{label}</label>}
      
      {Toolbar}

      <div style={{ flexGrow: 1, position: 'relative' }}>
        {isSourceMode ? (
          <textarea
            value={value}
            onChange={handleRawChange}
            disabled={disabled}
            placeholder={placeholder}
            style={{
              width: '100%',
              height: '100%',
              minHeight: '200px',
              padding: '12px',
              fontFamily: 'monospace',
              fontSize: '14px',
              border: 'none',
              outline: 'none',
              resize: 'vertical',
              display: 'block'
            }}
          />
        ) : (
          <EditorContent 
            editor={editor} 
            style={{ 
              padding: '0 12px',
              minHeight: '200px',
              cursor: disabled ? 'not-allowed' : 'text'
            }}
          />
        )}
      </div>

      <style>{`
        .ProseMirror {
          min-height: 200px;
          outline: none;
        }
        .ProseMirror p.is-editor-empty:first-child::before {
          content: attr(data-placeholder);
          float: left;
          color: #adb5bd;
          pointer-events: none;
          height: 0;
        }
        .ProseMirror pre {
          background: #0d0d0d;
          color: #fff;
          font-family: 'JetBrainsMono', monospace;
          padding: 0.75rem 1rem;
          border-radius: 0.5rem;
        }
        .ProseMirror code {
          color: inherit;
          padding: 0;
          background: none;
          font-size: 0.8rem;
        }
      `}</style>
    </div>
  );
};

export default RichTextEditor;