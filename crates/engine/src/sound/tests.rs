use super::scaled;
use crate::alerts::Volume;

fn wave(format: u16, bits: u16, data: &[u8]) -> Vec<u8> {
    let mut wave = Vec::new();
    wave.extend_from_slice(b"RIFF");
    wave.extend_from_slice(&0_u32.to_le_bytes());
    wave.extend_from_slice(b"WAVE");
    wave.extend_from_slice(b"LIST");
    wave.extend_from_slice(&3_u32.to_le_bytes());
    wave.extend_from_slice(&[1, 2, 3, 0]);
    wave.extend_from_slice(b"fmt ");
    wave.extend_from_slice(&16_u32.to_le_bytes());
    wave.extend_from_slice(&format.to_le_bytes());
    wave.extend_from_slice(&1_u16.to_le_bytes());
    wave.extend_from_slice(&44_100_u32.to_le_bytes());
    wave.extend_from_slice(&88_200_u32.to_le_bytes());
    wave.extend_from_slice(&2_u16.to_le_bytes());
    wave.extend_from_slice(&bits.to_le_bytes());
    wave.extend_from_slice(b"data");
    wave.extend_from_slice(
        &u32::try_from(data.len())
            .expect("a short wave")
            .to_le_bytes(),
    );
    wave.extend_from_slice(data);
    wave
}

fn half() -> Volume {
    Volume::new(50).expect("50 is a volume")
}

fn shorts(samples: &[i16]) -> Vec<u8> {
    samples
        .iter()
        .flat_map(|sample| sample.to_le_bytes())
        .collect()
}

#[test]
fn scales_each_16_bit_sample_by_the_volume_and_keeps_every_other_byte() {
    let loud = wave(1, 16, &shorts(&[1000, -1000, i16::MAX, i16::MIN]));
    let quieter = scaled(&loud, half()).expect("a 16-bit wave scales");
    assert_eq!(quieter.len(), loud.len());
    let header = loud.len() - 8;
    assert_eq!(quieter.get(..header), loud.get(..header));
    assert_eq!(
        quieter.get(header..),
        Some(shorts(&[500, -500, i16::MAX / 2, i16::MIN / 2]).as_slice())
    );
    assert_eq!(scaled(&loud, Volume::LOUDEST), Some(loud.clone()));
    let silent = scaled(&loud, Volume::new(0).expect("0 is a volume")).expect("it scales");
    assert_eq!(silent.get(header..), Some(shorts(&[0, 0, 0, 0]).as_slice()));
}

#[test]
fn scales_8_bit_samples_around_their_silence_of_128() {
    let loud = wave(1, 8, &[128, 228, 28, 255]);
    let quieter = scaled(&loud, half()).expect("an 8-bit wave scales");
    assert_eq!(
        quieter.get(quieter.len() - 4..),
        Some([128, 178, 78, 191].as_slice())
    );
}

#[test]
fn scales_an_extensible_wave_and_refuses_what_it_cannot_read() {
    let extensible = wave(0xFFFE, 16, &shorts(&[200]));
    assert_eq!(
        scaled(&extensible, half())
            .and_then(|quieter| quieter.get(quieter.len() - 2..).map(<[u8]>::to_vec)),
        Some(shorts(&[100]))
    );
    assert_eq!(scaled(&wave(3, 32, &[0, 0, 128, 63]), half()), None);
    assert_eq!(scaled(&wave(1, 24, &[1, 2, 3]), half()), None);
    assert_eq!(scaled(b"RIFF\0\0\0\0AVI ", half()), None);
    assert_eq!(scaled(b"RIFF", half()), None);
    let mut cut = wave(1, 16, &shorts(&[1, 2]));
    cut.truncate(cut.len() - 1);
    assert_eq!(scaled(&cut, half()), None);
    let mut without_data = wave(1, 16, &[]);
    without_data.truncate(without_data.len() - 8);
    assert_eq!(scaled(&without_data, half()), None);
}
