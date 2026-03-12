import React, { useState, useCallback, useEffect } from 'react';
import validator from 'validator';
import { Plus, Trash2, AlertCircle } from 'lucide-react';

interface URLField {
  id: string;
  value: string;
  isValid: boolean;
  isTouched: boolean;
}

interface URLFieldListProps {
  initialUrls?: string[];
  onUrlsChange: (urls: string[]) => void;
  label?: string;
  maxUrls?: number;
  required?: boolean;
}

/**
 * URLFieldList Component
 * A secure, accessible form component for managing a dynamic list of validated URLs.
 */
const URLFieldList: React.FC<URLFieldListProps> = ({
  initialUrls = [''],
  onUrlsChange,
  label = 'Resource URLs',
  maxUrls = 10,
  required = false,
}) => {
  const [fields, setFields] = useState<URLField[]>(() =>
    initialUrls.map((url) => ({
      id: crypto.randomUUID(),
      value: url,
      isValid: url === '' ? !required : validator.isURL(url, { require_protocol: true }),
      isTouched: false,
    }))
  );

  const validateUrl = (url: string): boolean => {
    if (!url && !required) return true;
    return validator.isURL(url, {
      protocols: ['http', 'https'],
      require_protocol: true,
      require_valid_protocol: true,
      allow_underscores: false,
    });
  };

  const updateParent = useCallback(
    (currentFields: URLField[]) => {
      const validUrls = currentFields
        .map((f) => f.value.trim())
        .filter((val) => val !== '');
      onUrlsChange(validUrls);
    },
    [onUrlsChange]
  );

  const handleAddField = () => {
    if (fields.length >= maxUrls) return;
    const newFields = [
      ...fields,
      { id: crypto.randomUUID(), value: '', isValid: !required, isTouched: false },
    ];
    setFields(newFields);
  };

  const handleRemoveField = (id: string) => {
    if (fields.length <= 1 && required) {
      setFields([{ id: crypto.randomUUID(), value: '', isValid: false, isTouched: true }]);
      return;
    }
    const newFields = fields.filter((field) => field.id !== id);
    setFields(newFields);
    updateParent(newFields);
  };

  const handleChange = (id: string, value: string) => {
    const newFields = fields.map((field) => {
      if (field.id === id) {
        return {
          ...field,
          value,
          isValid: validateUrl(value),
          isTouched: true,
        };
      }
      return field;
    });
    setFields(newFields);
    updateParent(newFields);
  };

  return (
    <div className="w-full max-w-2xl space-y-4">
      <div className="flex items-center justify-between">
        <label className="block text-sm font-medium text-gray-700 dark:text-gray-200">
          {label} {required && <span className="text-red-500">*</span>}
        </label>
        <span className="text-xs text-gray-500">
          {fields.length} / {maxUrls}
        </span>
      </div>

      <div className="space-y-3">
        {fields.map((field, index) => (
          <div key={field.id} className="group relative">
            <div className="flex items-start space-x-2">
              <div className="relative flex-grow">
                <input
                  type="url"
                  value={field.value}
                  onChange={(e) => handleChange(field.id, e.target.value)}
                  placeholder="https://example.com"
                  className={`block w-full rounded-md border py-2 pl-3 pr-10 text-sm transition-colors focus:outline-none focus:ring-2 ${
                    !field.isValid && field.isTouched
                      ? 'border-red-500 focus:border-red-500 focus:ring-red-200'
                      : 'border-gray-300 focus:border-blue-500 focus:ring-blue-200 dark:border-gray-600 dark:bg-gray-800'
                  }`}
                  aria-invalid={!field.isValid}
                  aria-describedby={!field.isValid ? `url-error-${field.id}` : undefined}
                />
                {!field.isValid && field.isTouched && (
                  <div className="pointer-events-none absolute inset-y-0 right-0 flex items-center pr-3">
                    <AlertCircle className="h-5 w-5 text-red-500" />
                  </div>
                )}
              </div>

              <button
                type="button"
                onClick={() => handleRemoveField(field.id)}
                disabled={fields.length <= 1 && required}
                className="inline-flex items-center rounded-md border border-gray-300 bg-white p-2 text-gray-700 shadow-sm hover:bg-gray-50 focus:outline-none focus:ring-2 focus:ring-red-500 disabled:opacity-40 dark:border-gray-600 dark:bg-gray-800 dark:text-gray-300"
                aria-label={`Remove URL field ${index + 1}`}
              >
                <Trash2 className="h-4 w-4" />
              </button>
            </div>

            {!field.isValid && field.isTouched && (
              <p
                id={`url-error-${field.id}`}
                className="mt-1 text-xs text-red-600 dark:text-red-400"
              >
                Please enter a valid URL (including http:// or https://)
              </p>
            )}
          </div>
        ))}
      </div>

      <button
        type="button"
        onClick={handleAddField}
        disabled={fields.length >= maxUrls}
        className="inline-flex items-center space-x-2 text-sm font-medium text-blue-600 hover:text-blue-700 disabled:text-gray-400 dark:text-blue-400"
      >
        <Plus className="h-4 w-4" />
        <span>Add another URL</span>
      </button>
    </div>
  );
};

export default URLFieldList;