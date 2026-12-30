import { describe, expect, it } from 'vitest';
import { presentationEventTitle } from '../components/presentation/PresentationSummary';

describe('presentation event titles', () => {
  it('labels known harness events instead of returning the raw constant', () => {
    expect(presentationEventTitle('PLANNER_HARNESS_STARTED', 'en')).toBe('Planner harness started');
    expect(presentationEventTitle('PLANNER_HARNESS_STARTED', 'vi')).toBe('Bắt đầu bộ lập kế hoạch');
    expect(presentationEventTitle('PLAN_VERSION_RECORDED', 'en')).toBe('Plan version recorded');
  });

  it('humanizes an event type it has never seen', () => {
    expect(presentationEventTitle('CUSTOM_EVENT_STARTED', 'en')).toBe('Custom event started');
  });

  it('keeps the existing Vietnamese copy intact', () => {
    expect(presentationEventTitle('RUN_STARTED', 'vi')).toBe('Phiên chạy bắt đầu');
    expect(presentationEventTitle('PLANNER_RESPONSE_RECEIVED', 'vi'))
      .toBe('Đã nhận phản hồi từ mô hình lập kế hoạch');
  });
});
