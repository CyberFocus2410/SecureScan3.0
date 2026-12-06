import React from 'react';

interface ErrorBoundaryState {
  hasError: boolean;
  message: string;
}

export class ErrorBoundary extends React.Component<{ children: React.ReactNode }, ErrorBoundaryState> {
  constructor(props: { children: React.ReactNode }) {
    super(props);
    this.state = { hasError: false, message: '' };
  }

  static getDerivedStateFromError(error: Error): ErrorBoundaryState {
    return { hasError: true, message: error?.message || 'Unexpected rendering error.' };
  }

  render() {
    if (this.state.hasError) {
      return (
        <div role="alert" className="max-w-xl mx-auto my-12 p-6 rounded-xl border border-red-200 bg-red-50 dark:bg-red-950/30 dark:border-red-900">
          <h2 className="text-base font-bold text-red-800 dark:text-red-300">Application Error</h2>
          <p className="mt-2 text-sm text-red-700 dark:text-red-400">{this.state.message}</p>
          <button
            type="button"
            onClick={() => this.setState({ hasError: false, message: '' })}
            className="mt-4 px-4 py-2 text-xs font-semibold rounded-lg bg-red-700 text-white hover:bg-red-800"
          >
            Retry
          </button>
        </div>
      );
    }
    return this.props.children;
  }
}
